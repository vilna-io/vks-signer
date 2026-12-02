package announcement_responder

import (
	"context"
	"errors"
	"fmt"

	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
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
// Round one is the draft: every DKG attestation and activation test present,
// no acceptances. The signer verifies what a draft can be verified on
// (artifact.VerifyDraftCertificate: vks-core's thirteen checks plus this
// signer's own local ones) and answers with its own signed acceptance, which
// is the only thing the Hub is still missing. Round two is the complete
// certificate: the full fifteen-check verification runs with every
// participant's acceptance in place, and only then does this signer make the
// epoch active. The rounds exist because a CertificateAcceptance binds the
// certificate's own hash, which AccountCertificate.Canonical is built to make
// computable before any acceptance exists (R-24e's fixpoint, kept).
func (w *Worker) certificate(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	certificate, err := artifacts.DecodeAccountCertificate(frame.Canonical)
	if err != nil {
		return nil, fmt.Errorf("decoding the announced certificate: %w", err)
	}

	accountID := ids.AccountIDFromUUID(certificate.AccountID)

	// The certificate frame carries no correlation axis of its own; the
	// artifact names all four, the DKG attempt included. session.proto states
	// the rule this obeys — "ProtocolError carries every correlation value
	// known at the failure site" — and the attempt is one of them: an account
	// whose certificate this signer refuses cannot become active on that key
	// generation, so a Hub still holding it open has exactly this refusal as
	// its reason to close it and mint a replacement.
	control := frame.
		forAccount(certificate.AccountID, certificate.AccountManifestHash, certificate.KeyEpoch).
		forAttempt(ids.AttemptIDFromUUID(certificate.DKGAttemptID))

	local, refusal, err := w.resolveCertificateLocal(ctx, accountID, certificate, control)
	if err != nil || refusal != nil {
		return refusal, err
	}

	final, refusal := verifyCertificate(certificate, control, local, w.chains)
	if refusal != nil {
		return refusal, nil
	}

	stored, err := w.ceremonies.Accept(ctx, accountservice.Certification{
		AccountID:           accountID,
		KeyEpoch:            int64(certificate.KeyEpoch),
		AccountManifestHash: certificate.AccountManifestHash,
		CertificateBytes:    control.Canonical,
		CertificateHash:     certificate.Hash(),
	})
	if err != nil {
		return w.refuseCertificate(
			ctx, control, audit.AccountSubject(ids.AccountIDFromUUID(certificate.AccountID)), certificate.Hash(), err)
	}

	if final {
		err = w.activate(ctx, certificate)
		if err != nil {
			return w.refuseCertificate(
				ctx, control, audit.AccountSubject(accountID), certificate.Hash(), err)
		}
	}

	return answer(pairing.ResponseCertificateAcceptance, stored.AcceptanceBytes)
}

// resolveCertificateLocal reads the account this certificate names and builds
// the local half every certificate check needs, turning the two ways that can
// fail into a wire refusal or a plain propagated error rather than mixing
// them: an account this signer never admitted, or a certificate this signer
// genuinely holds no DKG result for, are facts about the announcement and are
// refused; a storage fault reading either is left due for the runtime's own
// retry.
func (w *Worker) resolveCertificateLocal(
	ctx context.Context,
	accountID ids.AccountID,
	certificate *artifacts.AccountCertificate,
	control announcement,
) (artifact.Local, *pairing.SignerFrame, error) {
	var none artifact.Local

	existing, err := w.accounts.Account(ctx, accountID)
	if err != nil {
		return none, nil, fmt.Errorf("reading the account this certificate names: %w", err)
	}

	if existing == nil {
		return none, refuse(pairing.ErrorStaleAttempt,
			"this signer never admitted the account this certificate names", control), nil
	}

	local, err := w.localCertificate(ctx, existing, certificate)
	if err != nil {
		if errors.Is(err, artifact.ErrLocalIncomplete) {
			return none, refuse(pairing.ErrorStaleAttempt,
				"this signer cannot build a local view of the account this certificate names", control), nil
		}

		return none, nil, fmt.Errorf("building the local view of the account this certificate names: %w", err)
	}

	return local, nil, nil
}

// localCertificate builds the local half every certificate check needs
// (domain/artifact.Local): the vault manifest this signer accepted, and the
// public key and address this signer's OWN DKG produced — read from the DKG
// attestation this signer stored as its response to the attempt the
// certificate names, never from the certificate's own claims about them.
func (w *Worker) localCertificate(
	ctx context.Context, existing *account.Account, certificate *artifacts.AccountCertificate,
) (artifact.Local, error) {
	var none artifact.Local

	accepted, err := w.vaultManifestOf(ctx, certificate.VaultHash)
	if err != nil {
		return none, err
	}

	dkgAttempt, err := w.ceremonies.Attempt(ctx, ids.AttemptIDFromUUID(certificate.DKGAttemptID))
	if err != nil {
		return none, fmt.Errorf("reading this signer's own DKG attempt: %w", err)
	}

	if dkgAttempt == nil || len(dkgAttempt.ResponseBytes) == 0 {
		return none, fmt.Errorf("this signer holds no DKG result for the attempt this certificate names: %w",
			artifact.ErrLocalIncomplete)
	}

	response, err := artifact.DecodeResponse(dkgAttempt.ResponseBytes)
	if err != nil {
		return none, fmt.Errorf("decoding this signer's own DKG attestation: %w", err)
	}

	attestation, err := artifacts.DecodeDKGAttestation(response.Canonical)
	if err != nil {
		return none, fmt.Errorf("decoding this signer's own DKG attestation: %w", err)
	}

	var vaultManifest artifacts.VaultManifest
	if accepted != nil {
		vaultManifest = accepted.Manifest
	}

	return artifact.Local{
		Vault:               vaultManifest,
		AccountID:           existing.AccountID.UUID(),
		AccountManifestHash: account.PrefixedHash(existing.AccountManifestHash),
		KeyEpoch:            uint64(existing.KeyEpoch),
		PublicKey:           attestation.PublicKey,
		Address:             attestation.Address,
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
// verified with VerifyCertificate over all fifteen checks.
func verifyCertificate(
	certificate *artifacts.AccountCertificate,
	control announcement,
	local artifact.Local,
	chains chain.Set,
) (bool, *pairing.SignerFrame) {
	if len(control.Acceptances) == 0 {
		err := artifact.VerifyDraftCertificate(certificate, local, chains)
		if err != nil {
			return false, refuse(pairing.ErrorStaleAttempt,
				"this certificate failed draft verification", control)
		}

		return false, nil
	}

	acceptances := make([]*artifacts.CertificateAcceptance, 0, len(control.Acceptances))

	for _, announced := range control.Acceptances {
		acceptance, err := artifacts.DecodeCertificateAcceptance(announced.Canonical)
		if err != nil {
			return true, refuse(pairing.ErrorStaleAttempt,
				"one of this certificate's acceptances did not decode", control)
		}

		acceptance.IdentitySignature = announced.IdentitySignature
		acceptances = append(acceptances, acceptance)
	}

	certificate.Acceptances = acceptances

	err := artifact.VerifyCertificate(certificate, local, chains)
	if err != nil {
		return true, refuse(pairing.ErrorStaleAttempt, "this certificate failed verification", control)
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
		return refuse(pairing.ErrorAccountStateInvalid,
			"this account is terminal and accepts no certificate publication", control), nil
	}

	if !errors.Is(cause, errorz.AccountCertificateConflict) {
		return nil, cause
	}

	err := w.evidence.Record(ctx, subject, audit.EventMismatchDetected, certificateHash, w.now().UTC())
	if err != nil {
		return nil, fmt.Errorf("recording the certificate conflict: %w", err)
	}

	// Resolve the matched certificate-conflict sentinel to STALE_ATTEMPT rather
	// than resolving a potentially different outer cause.
	return refuse(protocolCode(errorz.AccountCertificateConflict),
		"this account epoch already carries a different certificate", control), nil
}

// activate makes the verified certificate this signer's active epoch.
func (w *Worker) activate(ctx context.Context, certificate *artifacts.AccountCertificate) error {
	err := w.ceremonies.Activate(ctx, accountservice.Activation{
		AccountID:       ids.AccountIDFromUUID(certificate.AccountID),
		KeyEpoch:        int64(certificate.KeyEpoch),
		CertificateHash: certificate.Hash(),
		PublicKey:       certificate.PublicKey,
		Address:         certificate.Address,
	})
	if err != nil {
		return fmt.Errorf("activating the certified account: %w", err)
	}

	return nil
}
