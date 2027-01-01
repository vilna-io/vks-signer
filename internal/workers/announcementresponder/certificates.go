package announcementresponder

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// certificate reacts to the Hub's announcement of an account certificate, in
// either of the two rounds it has.
//
// Round one is the draft: every attestation and activation test present, no
// acceptances. The signer verifies what a draft can be verified on and
// answers with its own signed acceptance, which is the only thing the Hub is
// still missing. A draft at key epoch 0 is the certificate of the account's
// key generation (artifact.VerifyDraftCertificate: vks-core's draft checks
// plus this signer's own local ones); a draft above it continues a final
// certificate the node stores after a change of access, and the change's
// service judges and accepts it (Transfers.AcceptDraft). Round two is the
// final certificate, with every participant's acceptance in place, and the
// change's service judges it, stores it and states that it did
// (Transfers.TakeFinal), whatever its key epoch. The final of a key
// generation the node took part in first runs the full verification against
// the node's own key generation and makes the epoch active; only then is it
// handed on to be stored and stated. Nothing is signed or stored for a
// certificate that failed any check. The rounds exist because a
// CertificateAcceptance binds the certificate's own hash, which
// AccountCertificate.Canonical is built to make computable before any
// acceptance exists (the fixpoint, kept).
func (w *Worker) certificate(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	certificate, err := artifacts.DecodeAccountCertificate(frame.Canonical)
	if err != nil {
		w.selfTestDrops.undecodableArtifact()

		//nolint:nilerr,nilnil // bytes the hub sent that name nothing to answer under are no failure of the node.
		return nil, nil
	}

	accountID := ids.AccountID(certificate.AccountID)

	// The certificate frame carries nothing outside its artifact; the answer
	// names the certificate: its account, key epoch and hash.
	control := frame.forCertificate(certificate)
	draft := len(control.Acceptances) == 0

	if certificate.KeyEpoch > 0 {
		return w.changeCertificate(ctx, certificate, control)
	}

	existing, admitted, err := w.accounts.Account(ctx, accountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account this certificate names")
	}

	if !admitted && draft {
		return w.unheldCertificate(ctx, certificate, control)
	}

	if !draft && !ownKeyGeneration(existing, admitted) {
		return w.assembleFinal(ctx, control)
	}

	lack, held, err := w.certificateVault(ctx, certificate)
	if err != nil || !held {
		return lackingCertificateVault(lack, control, err)
	}

	return w.ceremonyCertificate(ctx, accountID, existing, certificate, control)
}

// ownKeyGeneration reports whether the node's row of the account is the one
// its own key generation made, at key epoch zero: only then does a final at
// key epoch zero take the key generation's path. A row above it is a holder
// that joined the account through a change of access, or one that moved on
// from key epoch zero, and the final at key epoch zero is a base or an
// earlier final to store, as every other final is.
func ownKeyGeneration(existing *account.Account, admitted bool) bool {
	return admitted && existing.KeyEpoch == 0
}

// changeCertificate answers a certificate above key epoch zero, which a
// change of access made: a draft is judged for the node's acceptance, a
// final for storing.
func (w *Worker) changeCertificate(
	ctx context.Context, certificate *artifacts.AccountCertificate, control announcement,
) (*pairing.SignerFrame, error) {
	if len(control.Acceptances) == 0 {
		return w.acceptDraft(ctx, certificate, control)
	}

	return w.assembleFinal(ctx, control)
}

// acceptDraft answers a draft above key epoch zero: the node's acceptance as
// it stored it, byte for byte, or the verdict of the rule the draft failed.
func (w *Worker) acceptDraft(
	ctx context.Context, draft *artifacts.AccountCertificate, control announcement,
) (*pairing.SignerFrame, error) {
	accepted, err := w.transfers.AcceptDraft(ctx, ids.AccountID(draft.AccountID), draft)
	if err != nil {
		return nil, werr.Wrapf(err, "accepting the draft of the account's certificate")
	}

	if accepted.Refused != "" {
		return refuseDraft(accepted.Refused, control)
	}

	return answer(pairing.ResponseCertificateAcceptance, accepted.Acceptance)
}

// assembleFinal attaches the frame's acceptances to the certificate it
// carries and hands the final on to be judged, stored and stated. A final
// whose acceptances do not decode, or that carries more than a vault has
// participants, fails its checks.
func (w *Worker) assembleFinal(ctx context.Context, control announcement) (*pairing.SignerFrame, error) {
	acceptances := make([]artifact.Signed, 0, len(control.Acceptances))
	for _, announced := range control.Acceptances {
		acceptances = append(acceptances, artifact.Signed{
			Canonical: announced.Canonical, IdentitySignature: announced.IdentitySignature,
		})
	}

	final, err := artifact.AssembleCertificate(control.Canonical, acceptances)
	if err != nil {
		//nolint:nilerr // the refusal IS the answer: the hub sent acceptances that do not decode.
		return refuse(pairing.RefusalReasonCheckFailed, "the final certificate's acceptances did not decode",
			control), nil
	}

	return w.takeFinal(ctx, final, control)
}

// takeFinal answers a final certificate: the node's statement that it stored
// it, as it stored it, or the verdict of the rule the final failed. A final
// the node switched to ended the account's live change runs in the unit
// that switched; their native work is stopped here, once that unit
// committed, as an admission stops the run it replaced.
func (w *Worker) takeFinal(
	ctx context.Context, final *artifacts.AccountCertificate, control announcement,
) (*pairing.SignerFrame, error) {
	taken, err := w.transfers.TakeFinal(ctx, ids.AccountID(final.AccountID), final)
	if err != nil {
		return nil, werr.Wrapf(err, "storing the final certificate of the account")
	}

	for _, ended := range taken.Ended {
		w.relay.Abort(ended)
	}

	if taken.Refused != "" || taken.Stored == nil {
		return refuseFinal(taken.Refused, control)
	}

	return storedFrame(control.subject, pairing.SignedArtifact{
		Canonical: taken.Stored.Canonical, IdentitySignature: taken.Stored.Signature,
	}), nil
}

// unheldCertificate answers a draft at key epoch zero of an account this
// signer holds no row of, and stores nothing. Every holder of the version
// took part in the key generation, so a node without the account holds no
// share of it: the answer says what it lacks, from its own record of the
// vault version the certificate names.
func (w *Worker) unheldCertificate(
	ctx context.Context, certificate *artifacts.AccountCertificate, control announcement,
) (*pairing.SignerFrame, error) {
	lack, held, err := w.certificateVault(ctx, certificate)
	if err != nil || !held {
		return lackingCertificateVault(lack, control, err)
	}

	return lacking(heldNoShare, "this signer holds no share of the account this certificate names", control), nil
}

// certificateVault reports whether this signer holds the vault version a
// certificate names as final, and what it lacks when it does not: a vault it
// holds no version of, or a version it does not hold as final.
func (w *Worker) certificateVault(
	ctx context.Context, certificate *artifacts.AccountCertificate,
) (heldState, bool, error) {
	version, found, err := w.acceptedVaults.VersionByHash(ctx, certificate.VaultHash)
	if err != nil {
		return heldUnknownVault, false, werr.Wrapf(err, "reading the vault version this certificate names")
	}

	if found && version.OnChain() {
		return heldUnknownVault, true, nil
	}

	if found {
		return heldVersionBehind, false, nil
	}

	versions, err := w.acceptedVaults.Chain(ctx, ids.VaultID(certificate.VaultManifest.VaultID))
	if err != nil {
		return heldUnknownVault, false, werr.Wrapf(err, "reading this signer's chain of the certificate's vault")
	}

	if len(versions) == 0 {
		return heldUnknownVault, false, nil
	}

	return heldVersionBehind, false, nil
}

// lackingCertificateVault answers a certificate whose vault version this
// signer does not hold as final, or returns the error that kept it from
// reading it.
func lackingCertificateVault(
	lack heldState, control announcement, err error,
) (*pairing.SignerFrame, error) {
	if err != nil {
		return nil, err
	}

	return lacking(lack, "this signer does not hold the vault version this certificate names as final", control), nil
}

// ceremonyCertificate is the reaction to a certificate at key epoch zero of
// an account this signer admitted, in either round: the draft is answered
// with the node's acceptance, and the final of the node's own key generation,
// once the account is active at it, is stored and stated by the one path
// every final takes (takeFinal). The account becomes active in one unit and
// the final is stored with its statement in the next, so a delivery that
// finds the account active without its final stores it then. existing is
// the signer's account row the announcement was routed on.
func (w *Worker) ceremonyCertificate(
	ctx context.Context,
	accountID ids.AccountID,
	existing *account.Account,
	certificate *artifacts.AccountCertificate,
	control announcement,
) (*pairing.SignerFrame, error) {
	local, refusal, err := w.resolveCertificateLocal(ctx, existing, certificate, control)
	if err != nil || refusal != nil {
		return refusal, err
	}

	final, refusal := verifyCertificate(certificate, control, local, w.chains)
	if refusal != nil {
		return refusal, nil
	}

	stored, err := w.ceremonies.Accept(ctx, CertificateAcceptance{
		AccountID:           accountID,
		KeyEpoch:            int64(certificate.KeyEpoch),
		AccountManifestHash: certificate.AccountManifestHash,
		CertificateHash:     certificate.Hash(),
	})
	if err != nil {
		return w.refuseCertificate(
			ctx, control, audit.AccountSubject(ids.AccountID(certificate.AccountID)), certificate.Hash(), err)
	}

	if !final {
		return answer(pairing.ResponseCertificateAcceptance, stored.Acceptance.Bytes)
	}

	err = w.activate(ctx, certificate)
	if err != nil {
		return w.refuseCertificate(
			ctx, control, audit.AccountSubject(accountID), certificate.Hash(), err)
	}

	return w.takeFinal(ctx, certificate, control)
}

// resolveCertificateLocal builds the local half every certificate check
// needs for an account this signer admitted, turning the two ways that can
// fail into a wire refusal or a plain propagated error rather than mixing
// them: a certificate this signer genuinely holds no DKG result for is a
// fact about the announcement and is refused; a storage fault reading it is
// left due for the runtime's own retry.
func (w *Worker) resolveCertificateLocal(
	ctx context.Context,
	existing *account.Account,
	certificate *artifacts.AccountCertificate,
	control announcement,
) (artifact.Local, *pairing.SignerFrame, error) {
	var none artifact.Local

	local, err := w.localCertificate(ctx, existing, certificate)
	if err != nil {
		if errors.Is(err, artifact.ErrLocalIncomplete) {
			return none, lacking(heldNoShare,
				"this signer holds no key generation result for the state this certificate names", control), nil
		}

		return none, nil, werr.Wrapf(err, "building the local view of the account this certificate names")
	}

	return local, nil, nil
}

// localCertificate builds the local half every certificate check needs
// (domain/artifact.Local): the vault manifest this signer accepted, its chain
// of final versions of that vault, and the public key and address this
// signer's OWN key generation produced — read from the attestation this
// signer stored as its response to the attempt the certificate names, never
// from the certificate's own claims about them.
//
// The stored attestation is a key attestation, which also gives the seat and
// the attestation itself (ownAttestation).
func (w *Worker) localCertificate(
	ctx context.Context, existing *account.Account, certificate *artifacts.AccountCertificate,
) (artifact.Local, error) {
	var none artifact.Local

	accepted, err := w.vaultManifestOf(ctx, certificate.VaultHash)
	if err != nil {
		return none, err
	}

	dkgAttempt, hasDKG, err := w.ceremonies.Attempt(ctx, ids.AttemptID(certificate.DKGAttemptID))
	if err != nil {
		return none, werr.Wrapf(err, "reading this signer's own key generation attempt")
	}

	if !hasDKG || len(dkgAttempt.ResponseBytes) == 0 {
		return none, werr.Wrapf(
			artifact.ErrLocalIncomplete,
			"this signer holds no key generation result for the attempt this certificate names",
		)
	}

	response, err := artifact.DecodeResponse(dkgAttempt.ResponseBytes)
	if err != nil {
		return none, werr.Wrapf(err, "decoding this signer's own key generation answer")
	}

	var (
		vaultManifest artifacts.VaultManifest
		links         []string
	)

	if accepted != nil {
		vaultManifest = accepted.Manifest

		links, err = w.chainOf(ctx, accepted.VaultID)
		if err != nil {
			return none, err
		}
	}

	local, err := ownAttestation(response)
	if err != nil {
		return none, err
	}

	local.Vault = vaultManifest
	local.Chain = links
	local.AccountID = existing.AccountID
	local.AccountManifestHash = account.PrefixedHash(existing.AccountManifestHash)
	local.KeyEpoch = uint64(existing.KeyEpoch)

	return local, nil
}

// chainOf is this signer's chain of final versions of the vault by hash, its
// first version at index 0.
func (w *Worker) chainOf(ctx context.Context, vaultID ids.VaultID) ([]string, error) {
	versions, err := w.acceptedVaults.Chain(ctx, vaultID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading this signer's chain of the vault")
	}

	hashes := make([]string, 0, len(versions))
	for _, version := range versions {
		hashes = append(hashes, version.VaultHash)
	}

	return hashes, nil
}

// ownAttestation reads the attested half of the local view from this
// signer's stored key generation answer, a key attestation. A stored answer
// that is not one is a storage fault.
func ownAttestation(response artifact.Response) (artifact.Local, error) {
	var none artifact.Local

	keyAttestation, err := artifacts.DecodeKeyAttestation(response.Canonical)
	if err != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"this signer's own key generation answer is not a key attestation")
	}

	//nolint:exhaustruct_v5 // the caller sets the stored bindings.
	return artifact.Local{
		PublicKey: keyAttestation.PublicKey,
		Address:   keyAttestation.Address,
		Seat:      keyAttestation.Seat,
		KeyAttestation: artifact.Signed{
			Canonical: response.Canonical, IdentitySignature: response.IdentitySignature,
		},
	}, nil
}

// verifyCertificate runs the verification the announced round allows, and
// reports whether this is the final round.
//
// chains is this process's own chain.Set: check 7 derives the account's
// address through the family that serves the manifest's address format, so
// the set is what keeps the derivation runnable wherever verification runs.
//
// The rounds are told apart by the acceptances the FRAME carries, not by the
// certificate's own bytes: the canonical encoding excludes acceptances
// entirely, so both rounds announce the same artifact and only the frame
// differs. A draft is verified with VerifyDraftCertificate; a complete
// certificate has its acceptances decoded from the frame, attached, and is
// verified with VerifyCertificate over all of vks-core's checks.
func verifyCertificate(
	certificate *artifacts.AccountCertificate,
	control announcement,
	local artifact.Local,
	chains chain.Set,
) (bool, *pairing.SignerFrame) {
	if len(control.Acceptances) == 0 {
		err := artifact.VerifyDraftCertificate(certificate, local, chains)
		if err != nil {
			return false, refuse(pairing.RefusalReasonCheckFailed,
				"this certificate failed draft verification", control)
		}

		return false, nil
	}

	acceptances := make([]*artifacts.CertificateAcceptance, 0, len(control.Acceptances))

	for _, announced := range control.Acceptances {
		acceptance, err := artifacts.DecodeCertificateAcceptance(announced.Canonical)
		if err != nil {
			return true, refuse(pairing.RefusalReasonCheckFailed,
				"one of this certificate's acceptances did not decode", control)
		}

		acceptance.IdentitySignature = announced.IdentitySignature
		acceptances = append(acceptances, acceptance)
	}

	certificate.Acceptances = acceptances

	err := artifact.VerifyCertificate(certificate, local, chains)
	if err != nil {
		return true, refuse(pairing.RefusalReasonCheckFailed, "this certificate failed verification", control)
	}

	return true, nil
}

// refuseCertificate answers a second, DIFFERENT certificate for one account
// epoch.
//
// Certificates are append-only by (account, key epoch) and are never
// overwritten, so a conflicting one is the Hub contradicting itself: it is
// recorded in the append-only chain and answered, exactly as a conflicting
// vault manifest or intent is.
func (w *Worker) refuseCertificate(
	ctx context.Context,
	control announcement,
	subject audit.Subject,
	certificateHash string,
	cause error,
) (*pairing.SignerFrame, error) {
	if errors.Is(cause, errorz.AccountStateInvalid) {
		return refuse(pairing.RefusalReasonCheckFailed,
			"this account is terminal and accepts no certificate publication", control), nil
	}

	if !errors.Is(cause, errorz.AccountCertificateConflict) {
		return nil, cause
	}

	err := w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, certificateHash, w.now())
	if err != nil {
		return nil, werr.Wrapf(err, "recording the certificate conflict")
	}

	return refuse(pairing.RefusalReasonCheckFailed,
		"this account epoch already carries a different certificate", control), nil
}

// activate makes the verified certificate this signer's active epoch.
func (w *Worker) activate(ctx context.Context, certificate *artifacts.AccountCertificate) error {
	err := w.ceremonies.Activate(ctx, Activation{
		AccountID:       ids.AccountID(certificate.AccountID),
		KeyEpoch:        int64(certificate.KeyEpoch),
		CertificateHash: certificate.Hash(),
		PublicKey:       certificate.PublicKey,
		Address:         certificate.Address,
	})
	if err != nil {
		return werr.Wrapf(err, "activating the certified account")
	}

	return nil
}
