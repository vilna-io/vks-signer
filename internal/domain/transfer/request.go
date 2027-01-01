package transfer

import (
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// ChangeRequest is the request a change frame makes, as the node records it
// beside the run it admits: one canonical encoding of every field of the
// frame the judgement reads, but the two times. Two frames that differ in
// any of those fields make two requests, so a frame is a repeat of a run only
// when it asks for the same run.
//
// In order: the frame's account id, its key epoch, the manifest's exact
// bytes, the base key epoch, the set T in the frame's order and every proof
// as its canonical bytes and its signature, in the frame's order. The
// attempt id is the run's own key and is no part of it.
//
// The start and the deadline are left out: a hub stamps the start again on
// every pass and may extend the deadline as the run goes on, and a frame of
// the same run carrying them is the same request. The judgement reads the
// deadline only of a frame that is no repeat; a repeat is answered from its
// run, which keeps the deadline it was admitted with.
func ChangeRequest(frame ChangeFrame) []byte {
	accountID := frame.AccountID.UUID()

	return canonical.New().
		Bytes(accountID[:]).
		Uint64(frame.KeyEpoch).
		Nested(frame.Manifest).
		Uint64(frame.BaseKeyEpoch).
		Repeated(len(frame.Quorum), func(index int, member *canonical.Encoder) {
			id := frame.Quorum[index].UUID()
			member.Bytes(id[:])
		}).
		Repeated(len(frame.Proofs), func(index int, proof *canonical.Encoder) {
			proof.Nested(canonical.New().
				Bytes(frame.Proofs[index].Canonical).
				Bytes(frame.Proofs[index].IdentitySignature).
				Finish())
		}).
		Finish()
}

// ChangeRequestHash is the sha256:<hex> of the frame's request
// (ChangeRequest), the hash a run of it records.
func ChangeRequestHash(frame ChangeFrame) string {
	return artifact.Hash(ChangeRequest(frame))
}

// ErrChangeRequestMalformed refuses bytes that are not a run's request as
// ChangeRequest encodes one. The node wrote them; bytes that do not decode
// are its own storage's failure.
var ErrChangeRequestMalformed = errors.New("transfer: a stored change request does not decode")

// StoredRequest is a run's request as DecodeChangeRequest reads it back: the
// fields a run runs under. The proofs are read past and not returned: they
// were judged at admission.
type StoredRequest struct {
	AccountID    ids.AccountID
	KeyEpoch     uint64
	Manifest     []byte
	BaseKeyEpoch uint64
	// Quorum is T in the order the frame named it, which the run keeps.
	Quorum []ids.SignerID
}

// DecodeChangeRequest reads a run's request (ChangeRequest) back.
func DecodeChangeRequest(request []byte) (StoredRequest, error) {
	var stored StoredRequest

	decoder, err := canonical.NewDecoder(request)
	if err == nil {
		err = readRequest(decoder, &stored)
	}

	if err != nil {
		return StoredRequest{AccountID: ids.AccountID{}, KeyEpoch: 0, Manifest: nil, BaseKeyEpoch: 0, Quorum: nil},
			werr.Wrap(errors.Join(ErrChangeRequestMalformed, err))
	}

	return stored, nil
}

// readRequest reads every field of a request into stored, in ChangeRequest's
// order, the proofs read past.
func readRequest(decoder *canonical.Decoder, stored *StoredRequest) error {
	accountID, err := decoder.Bytes()
	if err == nil && len(accountID) != len(stored.AccountID) {
		err = werr.Wrapf(ErrChangeRequestMalformed, "an account id of %d bytes", len(accountID))
	}

	if err == nil {
		copy(stored.AccountID[:], accountID)
		stored.KeyEpoch, err = decoder.Uint64()
	}

	if err == nil {
		stored.Manifest, err = decoder.Nested()
	}

	if err == nil {
		stored.BaseKeyEpoch, err = decoder.Uint64()
	}

	if err == nil {
		stored.Quorum, err = decodeQuorum(decoder)
	}

	if err == nil {
		_, err = decoder.Repeated()
	}

	if err == nil {
		err = decoder.Finish()
	}

	return werr.Wrap(err)
}

// decodeQuorum reads T: each member is one field of its id's bytes.
func decodeQuorum(decoder *canonical.Decoder) ([]ids.SignerID, error) {
	members, err := decoder.Repeated()
	if err != nil {
		return nil, werr.Wrap(err)
	}

	quorum := make([]ids.SignerID, len(members))

	for index, member := range members {
		if len(member) != len(quorum[index]) {
			return nil, werr.Wrapf(ErrChangeRequestMalformed, "member %d of T has %d bytes", index, len(member))
		}

		copy(quorum[index][:], member)
	}

	return quorum, nil
}

// RunInputs are what a run the admission stored runs under, read from the
// node's records under the admission's locks: the manifest its request
// holds, the final certificate of its base key epoch, OldVersion, the vault
// version that certificate stands in, NewVersion, the node's current final
// version the manifest names, and T as the stored request holds it.
type RunInputs struct {
	Manifest   *artifacts.AccountManifest
	Base       *artifacts.AccountCertificate
	OldVersion artifacts.VaultManifest
	NewVersion artifacts.VaultManifest
	Quorum     []ids.SignerID
}

// Admitted is what one admission of a change frame came to. Decision is the
// judgement that answers it: a refusal, answered by its reason; a repeat,
// whose Run is the node's run of the same request; or a new run, whose Run
// is the run the admission stored and whose Replaced names the live run of
// the account it ended in its stead, if there was one, and whose Inputs are
// what the run runs under. A refusal stored nothing and carries no Run.
type Admitted struct {
	Decision ChangeDecision
	Run      *account.Attempt
	Replaced *ids.AttemptID
	Inputs   *RunInputs
}

// ChangeOutcome is what a run produced, for the unit that stores it: the
// run's attempt id, what it ran under, this signer's key attestation of the
// new share as the run answers it, and the new share sealed and pending.
type ChangeOutcome struct {
	AttemptID ids.AttemptID
	Inputs    RunInputs
	Response  artifact.Response
	Material  *account.Material
}
