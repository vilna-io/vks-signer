package artifact

import (
	"bytes"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// SuccessorLocal is what a draft of a successor is checked against on this
// node: the transfer try it admitted and the rows it holds of the account.
//
// AccountManifestHash, KeyEpoch and TargetHash are the try's: the manifest
// it admitted, the key epoch it runs at and the vault version it moves the
// account to. Seat is this node's seat in that version and KeyAttestation
// the key attestation it signed for the try, its canonical bytes and its
// signature, byte for byte. Chain is this node's chain of final versions of
// the vault by hash, its first version at index 0. Shares holds, for every
// other seat, each own public share this node stores for it: the one of
// every backup copy of the seat it keeps and the one it pinned for the
// seat. A seat with no entry has nothing stored to compare with, and an
// empty map says the node stores no copy and no pin of the account. A nil
// map is the caller's defect, not a statement about storage: it would turn
// off the one comparison of the other seats' shares, so the check refuses
// it (ErrLocalIncomplete).
type SuccessorLocal struct {
	AccountID           ids.AccountID
	AccountManifestHash string
	KeyEpoch            uint64
	TargetHash          string
	Seat                string
	KeyAttestation      Signed
	Chain               []string
	Shares              map[string][][]byte
}

// VerifySuccessorDraft checks a draft of a certificate that continues
// predecessor, before this node signs its acceptance of it.
//
// vks-core's VerifySuccessorDraft runs first, and every one of its checks
// must pass: predecessor is a final certificate, draft a layout-2 draft
// that names predecessor by hash and continues its account, key, address,
// key epoch, lineage, holders and own public shares. predecessor is the
// certificate the node chose as the try's base; the core's check that draft
// names it is what binds the draft to that choice.
//
// The core cannot say whether the draft is about this node's try. The local
// checks then follow, in order: the draft certifies local's account, under
// the try's manifest, at the try's key epoch and on the try's target
// version; its lineage is this node's chain or a start of it (onChain); it
// carries, for this node's seat, exactly the key attestation this node
// signed; and for every other seat, the own public share its key
// attestation names is every one this node stores for that seat. Only this
// node knows which share it attested and which copies it verified: vks-core
// proves each attestation is signed by its seat's holder, not that the
// share it names is the one the copies hold.
//
// chains is the set of chain families this process serves, as for
// VerifyCertificate. A local half without Shares is refused before any
// check (ErrLocalIncomplete). A failed core check wraps
// ErrCertificateInvalid, a failed local one ErrManifestMismatch. Every refusal names the check that
// failed and quotes no byte of either certificate: an error is a channel out
// of this process, and the certificates come from an untrusted hub.
func VerifySuccessorDraft(
	predecessor, draft *artifacts.AccountCertificate, local SuccessorLocal, chains chain.Set,
) error {
	if predecessor == nil || draft == nil {
		return werr.Wrapf(ErrCertificateInvalid, "no predecessor or no draft was given")
	}

	if local.Shares == nil {
		return werr.Wrapf(ErrLocalIncomplete, "no stored own public shares of the other seats were given")
	}

	err := coreVerified(artifacts.VerifySuccessorDraft(predecessor, draft, chains))
	if err != nil {
		return err
	}

	err = successorOfTry(draft, local)
	if err != nil {
		return err
	}

	err = onChain(draft, local.Chain)
	if err != nil {
		return werr.Wrapf(err, "the draft's lineage")
	}

	if !carriesOwnAttestation(draft, local.Seat, local.KeyAttestation) {
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted under a key attestation for this signer's seat that this signer did not sign",
			local.AccountID)
	}

	return sharesAsStored(draft, local)
}

// successorOfTry refuses a draft that is not about local's try: another
// account, manifest, key epoch or target version.
func successorOfTry(draft *artifacts.AccountCertificate, local SuccessorLocal) error {
	switch {
	case ids.AccountID(draft.AccountID) != local.AccountID:
		return werr.Wrapf(ErrManifestMismatch,
			"the draft certifies account %s and the try is of %s", draft.AccountID, local.AccountID)
	case draft.AccountManifestHash != local.AccountManifestHash:
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted under a manifest other than the try's", local.AccountID)
	case draft.KeyEpoch != local.KeyEpoch:
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted at key epoch %d and the try runs at %d", local.AccountID, draft.KeyEpoch,
			local.KeyEpoch)
	case draft.VaultHash != local.TargetHash:
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted under a vault version other than the try's target", local.AccountID)
	default:
		return nil
	}
}

// sharesAsStored refuses a draft in which another seat's key attestation
// names an own public share other than one this node stores for the seat.
// vks-core's checks passed, so every seat of the draft's vault version has
// its key attestation.
func sharesAsStored(draft *artifacts.AccountCertificate, local SuccessorLocal) error {
	for _, holder := range draft.VaultManifest.Participants {
		seat, seated := draft.VaultManifest.SeatOf(holder.SignerID)
		if !seated || seat == local.Seat {
			continue
		}

		attestation := attestationOfSeat(draft, seat)
		if attestation == nil {
			return werr.Wrapf(ErrManifestMismatch, "account %s is drafted without a seat's key attestation",
				local.AccountID)
		}

		if !everyStored(attestation.OwnPublicShare, local.Shares[seat]) {
			return werr.Wrapf(ErrManifestMismatch,
				"account %s is drafted under an own public share of another seat that differs from one "+
					"this signer stores for the seat", local.AccountID)
		}
	}

	return nil
}

// everyStored reports whether share is each of stored.
func everyStored(share []byte, stored [][]byte) bool {
	for _, held := range stored {
		if !bytes.Equal(share, held) {
			return false
		}
	}

	return true
}

// attestationOfSeat is the first key attestation of certificate that names
// seat; nil when there is none.
func attestationOfSeat(certificate *artifacts.AccountCertificate, seat string) *artifacts.KeyAttestation {
	for _, attestation := range certificate.KeyAttestations {
		if attestation != nil && attestation.Seat == seat {
			return attestation
		}
	}

	return nil
}

// carriesOwnAttestation reports whether certificate carries, for seat,
// exactly the attestation signed: its canonical bytes and its signature.
func carriesOwnAttestation(certificate *artifacts.AccountCertificate, seat string, signed Signed) bool {
	own := attestationOfSeat(certificate, seat)

	return own != nil && len(signed.Canonical) != 0 &&
		bytes.Equal(own.Canonical(), signed.Canonical) &&
		bytes.Equal(own.IdentitySignature, signed.IdentitySignature)
}

// SuccessorBinding is what a final certificate of a successor is matched to
// on this node: the account, this node's chain of final versions of the
// vault by hash, its first version at index 0, and this node's own signer
// id and identity key, under which its acceptance of the certificate must
// verify.
type SuccessorBinding struct {
	AccountID ids.AccountID
	Chain     []string
	SelfID    ids.SignerID
	SelfKey   identity.PublicKey
}

// VerifySuccessorFinal checks a final certificate that continues
// predecessor before this node makes it the account's state, and returns
// this node's own acceptance in it.
//
// vks-core's VerifySuccessor runs first, and every one of its checks must
// pass: predecessor and final each verify, final is of the second layout,
// names predecessor by hash and continues its account, key, address, key
// epoch, lineage, holders and own public shares. The core cannot say whose
// account and vault it is about, so the binding follows: final certifies
// bound.AccountID, under a vault version on bound.Chain, with a lineage that
// is bound.Chain or a start of it (onChain).
//
// Last, final must carry exactly one acceptance under bound.SelfID that
// names final's own hash, account, account manifest hash and key epoch, and
// verifies under bound.SelfKey. The core verifies each acceptance under the
// identity key the certificate's own attestations record; this check holds
// it to the key this node holds itself, so a hub that colludes with other
// holders cannot make the node take a state it never accepted. The
// acceptance is not compared with the one the node stores: a draft the
// node gave up and that completes later is still its own acceptance, and
// it is taken after the node signed one of a later draft.
//
// chains is the set of chain families this process serves, as for
// VerifyCertificate. Every refusal wraps ErrCertificateInvalid, names the
// check that failed and quotes no byte of either certificate.
func VerifySuccessorFinal(
	predecessor, final *artifacts.AccountCertificate, bound SuccessorBinding, chains chain.Set,
) (*artifacts.CertificateAcceptance, error) {
	if predecessor == nil || final == nil {
		return nil, werr.Wrapf(ErrCertificateInvalid, "no predecessor or no final certificate was given")
	}

	if len(bound.SelfKey) == 0 || len(bound.Chain) == 0 || bound.AccountID.IsZero() || bound.SelfID.IsZero() {
		return nil, werr.Wrapf(ErrCertificateInvalid,
			"the binding names no account, no verified vault version or no identity of this signer")
	}

	err := coreVerified(artifacts.VerifySuccessor(predecessor, final, chains))
	if err != nil {
		return nil, err
	}

	err = boundToChain(final, FinalBinding{AccountID: bound.AccountID, Chain: bound.Chain})
	if err != nil {
		return nil, err
	}

	return ownAcceptance(final, bound)
}

// ownAcceptance is final's one acceptance under bound.SelfID, about final
// and verified under bound.SelfKey.
func ownAcceptance(
	final *artifacts.AccountCertificate, bound SuccessorBinding,
) (*artifacts.CertificateAcceptance, error) {
	own, err := acceptanceBy(final, bound.SelfID)
	if err != nil {
		return nil, err
	}

	if !about(own, final) {
		return nil, werr.Wrapf(ErrCertificateInvalid, "this signer's own acceptance in it is about another certificate")
	}

	if own.Verify(bound.SelfKey) != nil {
		return nil, werr.Wrapf(ErrCertificateInvalid,
			"this signer's own acceptance in it does not verify under this signer's identity key")
	}

	return own, nil
}

// acceptanceBy is the one acceptance of signer final carries; a refusal
// when it carries none or more than one.
func acceptanceBy(final *artifacts.AccountCertificate, signer ids.SignerID) (*artifacts.CertificateAcceptance, error) {
	var own *artifacts.CertificateAcceptance

	for _, acceptance := range final.Acceptances {
		if acceptance == nil || ids.SignerID(acceptance.SignerID) != signer {
			continue
		}

		if own != nil {
			return nil, werr.Wrapf(ErrCertificateInvalid, "it carries more than one acceptance of this signer")
		}

		own = acceptance
	}

	if own == nil {
		return nil, werr.Wrapf(ErrCertificateInvalid, "it does not carry this signer's own acceptance")
	}

	return own, nil
}

// about reports whether acceptance names final: its hash, account, account
// manifest hash and key epoch.
func about(acceptance *artifacts.CertificateAcceptance, final *artifacts.AccountCertificate) bool {
	return acceptance.KeyEpoch == final.KeyEpoch && acceptance.AccountID == final.AccountID &&
		acceptance.AccountManifestHash == final.AccountManifestHash && acceptance.CertificateHash == final.Hash()
}
