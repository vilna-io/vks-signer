package announcementresponder

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// certificate reacts to the Hub's announcement of an account certificate, in
// either of the two rounds it has.
//
// Round one is the draft: every attestation and activation test present, no
// acceptances. The signer verifies what a draft can be verified on
// (artifact.VerifyDraftCertificate: vks-core's draft checks plus this
// signer's own local ones) and answers with its own signed acceptance, which
// is the only thing the Hub is still missing. Round two is the complete
// certificate: the full verification runs with every participant's
// acceptance in place, and only then does this signer make the epoch active.
// Nothing is signed or stored for a certificate that failed any check. While
// share restore is announced, the draft of a certificate above key epoch 0
// is a transfer's (successorDraft), and so is a complete certificate above
// key epoch 0 or of an account the signer holds above it (takeFinal). The
// rounds exist because a CertificateAcceptance binds the certificate's own
// hash, which AccountCertificate.Canonical is built to make computable
// before any acceptance exists (the fixpoint, kept).
func (w *Worker) certificate(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	certificate, err := artifacts.DecodeAccountCertificate(frame.Canonical)
	if err != nil {
		return nil, werr.Wrapf(err, "decoding the announced certificate")
	}

	accountID := ids.AccountID(certificate.AccountID)

	// The certificate frame carries no correlation axis of its own; the
	// artifact names all four, the DKG attempt included. session.proto states
	// the rule this obeys — "ProtocolError carries every correlation value
	// known at the failure site" — and the attempt is one of them: an account
	// whose certificate this signer refuses cannot become active on that key
	// generation, so a Hub still holding it open has exactly this refusal as
	// its reason to close it and mint a replacement.
	control := frame.
		forAccount(certificate.AccountID, certificate.AccountManifestHash, certificate.KeyEpoch).
		forAttempt(ids.AttemptID(certificate.DKGAttemptID))

	if w.successorDraftOf(certificate, control) {
		return w.successorDraft(ctx, accountID, control)
	}

	if w.finalOf(certificate, control) {
		return w.takeFinal(ctx, accountID, control)
	}

	existing, admitted, err := w.accounts.Account(ctx, accountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account this certificate names")
	}

	if !admitted {
		existing = nil
	}

	if existing != nil && existing.KeyEpoch > 0 && w.completeWhileRestoring(control) {
		return w.takeFinal(ctx, accountID, control)
	}

	return w.ceremonyCertificate(ctx, accountID, existing, certificate, control)
}

// ceremonyCertificate is the reaction to a certificate the account's key
// generation made, or one of an account the signer holds no state of: every
// round but the successor's draft successorDraft answers and the final
// certificate takeFinal answers. existing is the signer's account row the
// announcement was routed on, nil when it holds none.
func (w *Worker) ceremonyCertificate(
	ctx context.Context,
	accountID ids.AccountID,
	existing *account.Account,
	certificate *artifacts.AccountCertificate,
	control announcement,
) (*pairing.SignerFrame, error) {
	if existing == nil {
		return w.certificateWithoutState(ctx, accountID, control)
	}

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
		CertificateBytes:    control.Canonical,
		CertificateHash:     certificate.Hash(),
	})
	if err != nil {
		return w.refuseCertificate(
			ctx, control, audit.AccountSubject(ids.AccountID(certificate.AccountID)), certificate.Hash(), err)
	}

	if final {
		err = w.activate(ctx, certificate)
		if err != nil {
			return w.refuseCertificate(
				ctx, control, audit.AccountSubject(accountID), certificate.Hash(), err)
		}
	}

	return w.answerAccepted(ctx, certificate, control, stored)
}

// answerAccepted answers a certificate the signer accepted with its stored
// acceptance. A complete certificate -- told apart by the acceptances the
// frame carries, as verifyCertificate tells the rounds apart -- at key epoch
// 0 is handed to the record of a held account's certificate as transfer
// history only once its answer is decided.
func (w *Worker) answerAccepted(
	ctx context.Context, certificate *artifacts.AccountCertificate, control announcement, stored *account.Certificate,
) (*pairing.SignerFrame, error) {
	reply, err := answer(pairing.ResponseCertificateAcceptance, stored.AcceptanceBytes)
	if err != nil {
		return nil, err
	}

	if len(control.Acceptances) > 0 && certificate.KeyEpoch == 0 {
		w.recordHeld(ctx, ids.AccountID(certificate.AccountID), control)
	}

	return reply, nil
}

// recordHeld hands the complete certificate of a held account at key epoch
// 0 to the transfer service, which keeps the account's own as the history a
// later try starts from, after its answer is decided, whether or not a try
// is stored. A failure to record is logged within the budget of transfer
// faults and leaves the answer as it is: the hub sends the certificate
// again, and the record judges each delivery afresh.
func (w *Worker) recordHeld(ctx context.Context, accountID ids.AccountID, control announcement) {
	err := w.transfers.RecordHeld(ctx, accountID, pairing.CertificateFrame{
		Canonical: control.Canonical, Acceptances: control.Acceptances,
	})
	if err == nil {
		return
	}

	count, logged := w.transferFaultLogged()
	if !logged {
		return
	}

	log.Error().Err(err).Int64("seen_so_far", count).
		Msg("a certificate was answered but not recorded as a transfer base")
}

// completeWhileRestoring reports whether the announced certificate is
// complete, told apart by the acceptances the frame carries, while this
// build announces share restore.
func (w *Worker) completeWhileRestoring(control announcement) bool {
	return w.restoreAnnounced && len(control.Acceptances) > 0
}

// finalOf reports whether the announced certificate is a complete
// certificate above key epoch 0 while this build announces share restore: a
// final certificate of a transfer, which takeFinal answers whether or not
// the signer holds the account. A complete certificate at key epoch 0 goes
// there too when the signer's account row is above key epoch 0 (certificate),
// since the account moved on from it.
func (w *Worker) finalOf(certificate *artifacts.AccountCertificate, control announcement) bool {
	return certificate.KeyEpoch > 0 && w.completeWhileRestoring(control)
}

// takeFinal hands a final certificate to the switch and answers what the
// switch decided, which it stored before it returned: the signer's own
// acceptance when it switched the account or holds the certificate's row
// already, no frame when it kept the certificate as history or cannot judge
// it yet (the hub sends it again), and the error frame of the reason when it
// refused it. Nothing is recorded as a try's base afterwards: the switch
// records the certificate it takes itself. An outcome this worker does not
// know, or a refusal without its reason, is the signer's own failure and is
// answered with nothing.
func (w *Worker) takeFinal(
	ctx context.Context, accountID ids.AccountID, control announcement,
) (*pairing.SignerFrame, error) {
	switched, err := w.switches.Take(ctx, accountID, pairing.CertificateFrame{
		Canonical: control.Canonical, Acceptances: control.Acceptances,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "taking a final certificate")
	}

	switch switched.Outcome {
	case transfer.SwitchOutcomeSwitched, transfer.SwitchOutcomeStored:
		return answer(pairing.ResponseCertificateAcceptance, switched.Acceptance)
	case transfer.SwitchOutcomeHistory, transfer.SwitchOutcomeNotYet:
		return nil, nil //nolint:nilnil // a final kept as history or not judged yet is not answered.
	case transfer.SwitchOutcomeRefused:
		if switched.Refusal == nil {
			return nil, werr.Wrapf(errorz.BackendFailure, "the switch refused a final certificate without a reason")
		}

		return transferRefusal(*switched.Refusal, control), nil
	}

	return nil, werr.Wrapf(errorz.BackendFailure, "the switch answered a final certificate with %q", switched.Outcome)
}

// successorDraftOf reports whether the announced certificate is a draft of
// a certificate above key epoch 0 while this build announces share restore:
// a draft the acceptance of a successor answers (successorDraft).
func (w *Worker) successorDraftOf(certificate *artifacts.AccountCertificate, control announcement) bool {
	return w.restoreAnnounced && len(control.Acceptances) == 0 && certificate.KeyEpoch > 0
}

// successorDraft hands the draft of a certificate above key epoch 0 to the
// transfer service's acceptance, whether or not the signer holds the
// account: such a draft continues a transfer try, never a key generation of
// this signer's, so it reaches neither the local half of a certificate check
// nor the ceremonies' acceptance. The stored acceptance is answered as a
// certificate_acceptance response, a refusal with the error frame naming
// the account, the key epoch and the attempt the draft names (a successor's
// is the transfer's), and a draft the service cannot judge yet with no
// frame: the hub sends it again.
func (w *Worker) successorDraft(
	ctx context.Context, accountID ids.AccountID, control announcement,
) (*pairing.SignerFrame, error) {
	outcome, err := w.transfers.AcceptDraft(ctx, accountID, pairing.CertificateFrame{
		Canonical: control.Canonical, Acceptances: control.Acceptances,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "accepting a successor's draft")
	}

	switch {
	case outcome.Refusal != nil:
		return transferRefusal(*outcome.Refusal, control), nil
	case outcome.Acceptance != nil:
		return answer(pairing.ResponseCertificateAcceptance, outcome.Acceptance)
	default:
		return nil, nil //nolint:nilnil // a draft the signer cannot judge yet is not answered.
	}
}

// unknownAccountRefusal is the answer to a certificate of an account this
// signer never admitted and keeps no history of.
const unknownAccountRefusal = "this signer never admitted the account this certificate names"

// certificateWithoutState answers the certificate of an account this signer
// never admitted.
//
// While this build announces share restore, the complete certificate at key
// epoch 0 of such an account is kept as its history (Histories.Record) and
// answered with no frame: there is nothing to accept for an account this
// signer holds no share of, and a certificate it cannot judge yet stays due
// and is sent again. A certificate above key epoch 0 never reaches here
// while share restore is announced: its draft goes to successorDraft and its
// complete form to takeFinal. One the history refuses, a draft at key epoch
// 0, and every such certificate while share restore is not announced, are
// refused as an account this signer never admitted. An account row that
// appeared meanwhile leaves the control due, so the next announcement takes
// the path of an account this signer holds.
func (w *Worker) certificateWithoutState(
	ctx context.Context, accountID ids.AccountID, control announcement,
) (*pairing.SignerFrame, error) {
	if !w.restoreAnnounced || len(control.Acceptances) == 0 {
		return refuse(pairing.ErrorStaleAttempt, unknownAccountRefusal, control), nil
	}

	recorded, err := w.histories.Record(ctx, accountID, pairing.CertificateFrame{
		Canonical: control.Canonical, Acceptances: control.Acceptances,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "keeping the certificate of an account without state")
	}

	if recorded == transfer.RecordedRefused {
		return refuse(pairing.ErrorStaleAttempt, unknownAccountRefusal, control), nil
	}

	return nil, nil //nolint:nilnil // a certificate kept as history is not answered; one not judged yet stays due.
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
			return none, refuse(pairing.ErrorStaleAttempt,
				"this signer cannot build a local view of the account this certificate names", control), nil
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
// the attestation itself, or, for an account whose key generation stored one,
// a DKG attestation (ownAttestation).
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
// signer's stored key generation answer: a key attestation, or else a DKG
// attestation. A stored answer that is neither is a storage fault.
func ownAttestation(response artifact.Response) (artifact.Local, error) {
	var none artifact.Local

	keyAttestation, keyErr := artifacts.DecodeKeyAttestation(response.Canonical)
	if keyErr == nil {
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

	dkgAttestation, dkgErr := artifacts.DecodeDKGAttestation(response.Canonical)
	if dkgErr != nil {
		return none, werr.Wrapf(errors.Join(errorz.StorageFailure, keyErr, dkgErr),
			"this signer's own key generation answer is neither a key attestation nor a DKG attestation")
	}

	//nolint:exhaustruct_v5 // the caller sets the stored bindings; a DKG attestation names no seat.
	return artifact.Local{PublicKey: dkgAttestation.PublicKey, Address: dkgAttestation.Address}, nil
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

	err := w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, certificateHash, w.now())
	if err != nil {
		return nil, werr.Wrapf(err, "recording the certificate conflict")
	}

	// Resolve the matched certificate-conflict sentinel to STALE_ATTEMPT rather
	// than resolving a potentially different outer cause.
	return refuse(protocolCode(errorz.AccountCertificateConflict),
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
