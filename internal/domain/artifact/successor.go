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
// node: the change run it admitted and the rows it holds of the account.
//
// AccountManifestHash, KeyEpoch, BaseKeyEpoch and TargetHash are the run's:
// the manifest it admitted, the key epoch it ran at, the key epoch of the
// certificate it started from and the vault version it moves the account
// to. Seat is this node's seat in that version, KeyAttestation the
// key attestation it signed for the run, its canonical bytes and its
// signature, byte for byte, and OwnPublicShare the public part of the share
// the run left it, as stored beside that share. Chain is this node's chain
// of final versions of the vault by hash, its first version at index 0.
type SuccessorLocal struct {
	AccountID           ids.AccountID
	AccountManifestHash string
	KeyEpoch            uint64
	BaseKeyEpoch        uint64
	TargetHash          string
	Seat                string
	KeyAttestation      Signed
	OwnPublicShare      []byte
	Chain               []string
}

// VerifySuccessorDraft checks a draft of a certificate that continues
// predecessor, before this node signs its acceptance of it.
//
// vks-core's VerifySuccessorDraft runs first, and every one of its checks must
// pass: predecessor is a final certificate, draft a draft that names
// predecessor by hash and continues its account, key, address, key epoch,
// lineage, holders and own public shares. The core's check that draft
// names predecessor by hash binds the draft to predecessor, whichever
// certificate the draft chose to name.
//
// The core cannot say whether the draft is about this node's run. The local
// checks then follow, in order: predecessor certifies local's account at the
// key epoch the run started from, so the draft continues the run's base and
// no other final the node stores; the draft certifies local's account, under
// the run's manifest, at the run's key epoch and on the run's target
// version; its lineage is this node's chain or a start of it (onChain); it
// carries, for this node's seat, exactly the key attestation this node
// signed; and that attestation's own public share is the one stored with the
// node's share. Only this node knows which key attestation it signed for the
// run and which share it holds. No other seat's share is compared: the core
// checks only that every seat's share is new, and nothing the node holds
// says what another holder's share is.
//
// chains is the set of chain families this process serves, as for
// VerifyCertificate. A failed core check wraps ErrCertificateInvalid, a
// failed local one ErrManifestMismatch. Every refusal names the check that
// failed and quotes no byte of either certificate: an error is a channel out
// of this process, and the certificates come from an untrusted hub.
func VerifySuccessorDraft(
	predecessor, draft *artifacts.AccountCertificate, local SuccessorLocal, chains chain.Set,
) error {
	if predecessor == nil || draft == nil {
		return werr.Wrapf(ErrCertificateInvalid, "no predecessor or no draft was given")
	}

	err := coreVerified(artifacts.VerifySuccessorDraft(predecessor, draft, chains))
	if err != nil {
		return err
	}

	err = baseOfRun(predecessor, local)
	if err != nil {
		return err
	}

	err = successorOfRun(draft, local)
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

	if !carriesOwnShare(draft, local.Seat, local.OwnPublicShare) {
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted with an own public share for this signer's seat other than the share it holds",
			local.AccountID)
	}

	return nil
}

// baseOfRun refuses a predecessor that is not the certificate local's run
// started from: another account's, or one at another key epoch than the
// run's base.
func baseOfRun(predecessor *artifacts.AccountCertificate, local SuccessorLocal) error {
	switch {
	case ids.AccountID(predecessor.AccountID) != local.AccountID:
		return werr.Wrapf(ErrManifestMismatch,
			"the draft continues a certificate of account %s and the run is of %s", predecessor.AccountID,
			local.AccountID)
	case predecessor.KeyEpoch != local.BaseKeyEpoch:
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted continuing the certificate at key epoch %d and the run started from %d",
			local.AccountID, predecessor.KeyEpoch, local.BaseKeyEpoch)
	default:
		return nil
	}
}

// successorOfRun refuses a draft that is not about local's run: another
// account, manifest, key epoch or target version.
func successorOfRun(draft *artifacts.AccountCertificate, local SuccessorLocal) error {
	switch {
	case ids.AccountID(draft.AccountID) != local.AccountID:
		return werr.Wrapf(ErrManifestMismatch,
			"the draft certifies account %s and the run is of %s", draft.AccountID, local.AccountID)
	case draft.AccountManifestHash != local.AccountManifestHash:
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted under a manifest other than the run's", local.AccountID)
	case draft.KeyEpoch != local.KeyEpoch:
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted at key epoch %d and the run ran at %d", local.AccountID, draft.KeyEpoch,
			local.KeyEpoch)
	case draft.VaultHash != local.TargetHash:
		return werr.Wrapf(ErrManifestMismatch,
			"account %s is drafted under a vault version other than the run's target", local.AccountID)
	default:
		return nil
	}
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

// carriesOwnShare reports whether certificate's attestation for seat records
// share as its own public share.
func carriesOwnShare(certificate *artifacts.AccountCertificate, seat string, share []byte) bool {
	own := attestationOfSeat(certificate, seat)

	return own != nil && len(share) != 0 && bytes.Equal(own.OwnPublicShare, share)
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
// vks-core's VerifySuccessor runs first, and every one of its checks must pass:
// predecessor and final each verify, final names predecessor by hash and
// continues its account, key, address, key epoch, lineage, holders and own
// public shares. The core cannot say whose account and vault it is about, so
// the binding follows: final certifies bound.AccountID, under a vault version
// on bound.Chain, with a lineage that is bound.Chain or a start of it
// (onChain).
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

	err := VerifyContinuingFinal(predecessor, final, FinalBinding{AccountID: bound.AccountID, Chain: bound.Chain},
		chains)
	if err != nil {
		return nil, err
	}

	return ownAcceptance(final, bound)
}

// VerifyContinuingFinal is VerifySuccessorFinal without this node's own
// acceptance: vks-core's VerifySuccessor, every one of whose checks must
// pass, then the binding of final to bound.AccountID, a vault version on
// bound.Chain and a lineage that is bound.Chain or a start of it (onChain).
// It is what a final this node stores without making it the account's
// state is verified with, when the node stores its predecessor. A binding
// with no account or no version refuses. Every refusal wraps
// ErrCertificateInvalid, names the check that failed and quotes no byte of
// either certificate.
func VerifyContinuingFinal(
	predecessor, final *artifacts.AccountCertificate, bound FinalBinding, chains chain.Set,
) error {
	if predecessor == nil || final == nil {
		return werr.Wrapf(ErrCertificateInvalid, "no predecessor or no final certificate was given")
	}

	if len(bound.Chain) == 0 || bound.AccountID.IsZero() {
		return werr.Wrapf(ErrCertificateInvalid, "the binding names no account or no verified vault version")
	}

	err := coreVerified(artifacts.VerifySuccessor(predecessor, final, chains))
	if err != nil {
		return err
	}

	return boundToChain(final, bound)
}

// CarriesOwnAcceptance reports whether final carries exactly one acceptance
// under self that names final's own hash, account, account manifest hash and
// key epoch and verifies under key: the last check of VerifySuccessorFinal,
// asked on its own of a final the caller verified.
func CarriesOwnAcceptance(final *artifacts.AccountCertificate, self ids.SignerID, key identity.PublicKey) bool {
	if len(key) == 0 || final == nil || self.IsZero() {
		return false
	}

	_, err := ownAcceptance(final, SuccessorBinding{AccountID: ids.AccountID(final.AccountID), Chain: nil,
		SelfID: self, SelfKey: key})

	return err == nil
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
