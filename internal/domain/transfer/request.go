package transfer

import (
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

// Admitted is what one admission of a change frame came to. Decision is the
// judgement that answers it: a refusal, answered by its reason; a repeat,
// whose Run is the node's run of the same request; or a new run, whose Run
// is the run the admission stored and whose Replaced names the live run of
// the account it ended in its stead, if there was one. A refusal stored
// nothing and carries no Run.
type Admitted struct {
	Decision ChangeDecision
	Run      *account.Attempt
	Replaced *ids.AttemptID
}
