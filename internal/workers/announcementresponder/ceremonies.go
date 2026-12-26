package announcementresponder

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// accountManifest validates announcement bindings, the accepted vault and the
// account window, then adopts the announced DKG attempt and persists its result.
// Admission owns suite, capacity and vault-exclusivity checks inside its
// transaction; native computation remains behind the execution interface.
//
// While this build announces share restore, a manifest above key epoch zero
// is a transfer of an existing account and goes to the transfer admission
// instead (transferManifest); nothing of it reaches key generation. Without
// the capability it keeps the key generation path, which refuses it.
func (w *Worker) accountManifest(
	ctx context.Context,
	frame announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	manifest, err := artifacts.DecodeAccountManifest(frame.Canonical)
	if err != nil {
		return nil, werr.Wrapf(err, "decoding the announced account manifest")
	}

	refusal := checkAnnouncedBinding(*manifest, frame)
	if refusal != nil {
		return refusal, nil
	}

	// The frame's own axes and the manifest's agree from here on, so the
	// correlation is taken from the ARTIFACT, which also names the manifest
	// hash the frame has no field for.
	control := frame.forAccount(manifest.AccountID, manifest.Hash(), manifest.KeyEpoch)

	if manifest.KeyEpoch > 0 && w.restoreAnnounced {
		return w.transferManifest(ctx, control)
	}

	accepted, err := w.vaultManifestOf(ctx, manifest.VaultHash)
	if err != nil {
		return nil, err
	}

	refusal = checkAccountManifest(*manifest, accepted, control, w.now())
	if refusal != nil {
		return refusal, nil
	}

	return w.runDKG(ctx, accepted, manifest, control, live)
}

// transferManifest hands a transfer's account manifest to the transfer
// admission. An admitted try with a key attestation is answered with it, as
// stored. An admitted try without one, and a manifest the signer cannot
// judge yet, are answered with no frame: the new holder waits for its
// bundle, and the Hub sends the manifest again. A refusal is the error frame
// its reason names; a fault the admission reports beside a refusal (the
// refusal could not be recorded) does not change it, and is logged within
// the worker's budget. A refusal told with the node's mark is two frames:
// the stored acceptance as a certificate_acceptance response first, and the
// error frame after it on the same session, because the Hub reads the mark
// before it judges the refusal.
func (w *Worker) transferManifest(ctx context.Context, control announcement) (*pairing.SignerFrame, error) {
	outcome, err := w.transfers.AdmitManifest(ctx, TransferManifest{
		AccountID: control.AccountID, AttemptID: control.AttemptID,
		Manifest: control.Canonical, BaseKeyEpoch: control.BaseKeyEpoch, Proofs: control.SpentEpochProofs,
	})

	if outcome.Refusal != nil {
		if err != nil {
			w.logTransferFault(err, outcome.Refusal.Reason)
		}

		refusal := transferRefusal(*outcome.Refusal, control)
		if outcome.Mark == nil {
			return refusal, nil
		}

		told, answerErr := answer(pairing.ResponseCertificateAcceptance, outcome.Mark)
		if answerErr != nil {
			return nil, werr.Wrapf(answerErr, "telling the account's mark")
		}

		told.Follow = refusal

		return told, nil
	}

	if err != nil {
		return nil, werr.Wrapf(err, "admitting the transfer")
	}

	if attestation := outcome.KeyAttestation; attestation != nil {
		return signedAnswer(pairing.ResponseKeyAttestation, pairing.SignedArtifact{
			Canonical: attestation.Canonical, IdentitySignature: attestation.IdentitySignature,
		}, nil), nil
	}

	return nil, nil //nolint:nilnil // a try without a key attestation, or an unjudged one, is not answered.
}

// transferFaultLogBudget is how many faults beside a transfer refusal one
// process describes in full; past it they are counted, and reported every
// transferFaultLogInterval. A hub can send the refused frame as often as it
// likes, so the line is bounded however often the fault repeats.
const (
	transferFaultLogBudget   = 8
	transferFaultLogInterval = 1024
)

// logTransferFault logs a fault reported beside a transfer refusal, with
// the refusal's reason code and nothing the frame carried.
func (w *Worker) logTransferFault(cause error, reason transfer.Reason) {
	count, logged := w.transferFaultLogged()
	if !logged {
		return
	}

	log.Error().Err(cause).Str("reason", string(reason)).Int64("seen_so_far", count).
		Msg("a transfer refusal was answered but not recorded")
}

// transferFaultLogged counts one more transfer fault and reports whether
// its line is within the budget: one rule for every fault reported beside
// an answer, whichever frame it came with.
func (w *Worker) transferFaultLogged() (int64, bool) {
	count := w.transferFaults.Add(1)

	return count, count <= transferFaultLogBudget || count%transferFaultLogInterval == 0
}

// checkAnnouncedBinding refuses an announcement whose own correlation fields
// contradict the artifact it carries.
//
// The AccountManifest frame is the one control class the contract gives an
// account id and a key epoch of its own, beside the canonical manifest, and
// nothing on the wire makes the Hub keep them in step. Unchecked, a frame
// saying {account B, key epoch 7} over a valid manifest for account A epoch 0
// would admit A, run A's key generation and send A's MPC traffic, while every
// refusal about that work named B/7 — one announcement doing two different
// things, with the Hub told about neither.
//
// The MANIFEST is the authority: it is the signed artifact the whole ceremony
// is bound to, and the frame fields are routing labels the Hub composed. So the
// disagreement is refused rather than resolved in the manifest's favour: an
// announcement this signer cannot correlate is one it cannot answer for.
//
// It runs FIRST, before the accepted vault is even read, so a contradictory
// frame touches nothing at all — and it still answers with every correlation
// value known at the failure site, which for a contradiction is a shorter list
// than usual: the frame's own account and attempt (the Hub's correlation for
// the announcement it must terminate), the hash of the bytes that arrived
// (the one value neither side disputes), and no epoch at all.
func checkAnnouncedBinding(
	manifest artifacts.AccountManifest, frame announcement,
) *pairing.SignerFrame {
	about := frame.contradicted(manifest.Hash())

	if frame.AccountID != ids.AccountID(manifest.AccountID) {
		return refuse(pairing.ErrorStaleAttempt,
			"this announcement names an account other than the manifest it carries", about)
	}

	if frame.KeyEpoch != manifest.KeyEpoch {
		return refuse(pairing.ErrorStaleAttempt,
			"this announcement names a key epoch other than the manifest it carries", about)
	}

	return nil
}

// checkAccountManifest requires an accepted vault and an unexpired account
// manifest before touching stored state.
//
// A missing vault must remain a missing-row error, not a zero-value manifest:
// the zero manifest's publicly computable hash would otherwise let an account
// claim a vault this signer never accepted. Success guarantees a non-nil vault.
func checkAccountManifest(
	manifest artifacts.AccountManifest, accepted *vault.Version, control announcement, now time.Time,
) *pairing.SignerFrame {
	if accepted == nil {
		return refuse(pairing.ErrorStaleAttempt,
			"this account manifest does not name a vault this signer has accepted", control)
	}

	err := artifact.CheckAccountManifest(manifest, accepted.Manifest, now)
	if err == nil {
		return nil
	}

	if errors.Is(err, artifact.ErrManifestExpired) {
		return refuse(pairing.ErrorAttemptExpired,
			"this account manifest's window has elapsed", control)
	}

	if errors.Is(err, artifact.ErrKeyEpochUnsupported) {
		return refuse(pairing.ErrorStaleAttempt, "this account manifest cannot be admitted", control)
	}

	return refuse(pairing.ErrorStaleAttempt,
		"this account manifest does not name a vault this signer has accepted", control)
}

// refuseStart maps admission and adoption refusals to relay answers.
// Reusing an account or attempt identifier for different immutable input is a
// security failure and is audited before answering. Missing acceptance,
// unsupported capabilities, capacity limits and disallowed replacement are
// ordinary refusals and do not append security evidence.
func (w *Worker) refuseStart(
	ctx context.Context,
	control announcement,
	accepted *vault.Version,
	manifest *artifacts.AccountManifest,
	cause error,
) (*pairing.SignerFrame, error) {
	// The ATTEMPT half is asked FIRST, and the order is load-bearing rather
	// than stylistic: the repository classifies a reused attempt identifier
	// with errorz.AccountImmutableMismatch BESIDE account.ErrAttemptConflict —
	// the same code the account's own convergence refusal carries — so asking
	// the account question first would answer every reused attempt identifier
	// in the reused-account words, and name the wrong thing to the operator.
	if errors.Is(cause, account.ErrAttemptConflict) || errors.Is(cause, account.ErrAttemptNotRemintable) {
		subject, err := w.manifestSubject(ctx, accepted, manifest)
		if err != nil {
			return nil, err
		}

		return w.adoptionRefusal(ctx, control, subject, manifest.Hash(), cause)
	}

	if errors.Is(cause, errorz.AccountImmutableMismatch) {
		subject, err := w.manifestSubject(ctx, accepted, manifest)
		if err != nil {
			return nil, err
		}

		err = w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, manifest.Hash(), w.now())
		if err != nil {
			return nil, werr.Wrapf(err, "recording the account conflict")
		}

		// Resolve the matched Conflict sentinel, not an outer storage failure that
		// could incorrectly turn this permanent refusal into a retryable response.
		return refuse(protocolCode(errorz.AccountImmutableMismatch),
			"this account identifier was already admitted under a different manifest", control), nil
	}

	return w.answerAdmissionFailure(ctx, control, manifest, cause)
}

func (w *Worker) answerAdmissionFailure(
	ctx context.Context, control announcement, manifest *artifacts.AccountManifest, cause error,
) (*pairing.SignerFrame, error) {
	switch {
	case errors.Is(cause, errorz.VaultAccountInProgress):
		// A predecessor may still be applying its complete certificate on another
		// control strand. Keep this control due with the admission guard in force.
		return nil, werr.Wrapf(cause, "waiting for the vault's preceding account")
	case errors.Is(cause, errorz.AccountStateInvalid):
		return refuse(pairing.ErrorAccountStateInvalid,
			"this account is terminal and accepts no further ceremony work", control), nil
	case errors.Is(cause, errorz.VaultStateInvalid),
		errors.Is(cause, errorz.VaultNotFound),
		errors.Is(cause, errorz.AccountSuiteUnsupported),
		errors.Is(cause, errorz.AccountAddressFormatUnsupported),
		errors.Is(cause, errorz.SignerMaxAccountsReached),
		errors.Is(cause, errorz.SignerNotFound),
		errors.Is(cause, errorz.AccountManifestInvalid):
		return refuse(pairing.ErrorStaleAttempt, "this account manifest cannot be admitted", control), nil
	default:
		// Not a refusal at all, or the (nil, nil) defect: neither records
		// anything, so neither needs a subject the chain can hold.
		return w.adoptionRefusal(ctx, control, audit.NoSubject(), manifest.Hash(), cause)
	}
}

// manifestSubject names what an account-manifest refusal is EVIDENCE about,
// and it reads the account to decide because the chain will not take a claim
// nothing backs.
//
// audit.Subject's own rule — "naming one that does not exist would put a claim
// in the signed chain no row could back" — is enforced by the audit table's
// foreign keys, and admission and adoption being one transaction is what makes
// the case real: a reused attempt identifier leaves NO account, so filing its
// evidence under that account id fails the insert and turns a security event
// into a storage error.
//
// EITHER half may be absent, and neither is dereferenced on the way to finding
// out. The ingress above refuses an announcement whose vault this signer does
// not hold, so accepted is non-nil on every path that reaches here today; the
// nil arms are what keep a future caller from turning a refusal into a
// SIGSEGV on the control strand, which is where a hostile frame once ended
// this process (TestAReusedAttemptUnderAnUnknownVaultIsRefusedRatherThanKillingTheProcess).
func (w *Worker) manifestSubject(
	ctx context.Context, accepted *vault.Version, manifest *artifacts.AccountManifest,
) (audit.Subject, error) {
	accountID := ids.AccountID(manifest.AccountID)

	_, admitted, err := w.accounts.Account(ctx, accountID)
	if err != nil {
		return audit.NoSubject(), werr.Wrapf(err, "reading the account a refusal is evidence about")
	}

	switch {
	case accepted == nil && !admitted:
		return audit.NoSubject(), nil
	case accepted == nil:
		return audit.AccountSubject(accountID), nil
	case !admitted:
		return audit.VaultSubject(accepted.VaultID), nil
	default:
		return audit.AccountInVault(accepted.VaultID, accountID), nil
	}
}

// runDKG admits the announced account and adopts the Hub-minted attempt over
// it, then runs it.
func (w *Worker) runDKG(
	ctx context.Context,
	accepted *vault.Version,
	manifest *artifacts.AccountManifest,
	control announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	parentExpiry := time.UnixMilli(manifest.ExpiresAtUnixMs).UTC()
	accountID := ids.AccountID(manifest.AccountID)

	// Start admits and adopts in ONE transaction, and the conflict checks
	// inside it run before anything is written: a Hub that reused an attempt
	// identifier for different input leaves no account, no epoch and no
	// attempt row behind on its way to being refused. The key epoch is bounded
	// at the ingress above, so the cast is total.
	attempt, err := w.admissions.Start(ctx, Foundation{
		AccountID: accountID,
		Manifest:  *manifest,
	}, Adoption{
		AttemptID:    control.AttemptID,
		AccountID:    accountID,
		KeyEpoch:     int64(manifest.KeyEpoch),
		Kind:         account.AttemptKindDKG,
		RequestBytes: control.Canonical,
		RequestHash:  manifest.Hash(),
		ExpiresAt:    deadlineOf(control, parentExpiry),
		LiveDeadline: live,
		ParentExpiry: parentExpiry,
	})
	if err != nil || attempt == nil {
		return w.refuseStart(ctx, control, accepted, manifest, err)
	}

	return w.runDKGAttempt(ctx, attempt, manifest, control, live, parentExpiry)
}

// runDKGAttempt runs one adopted DKG attempt and commits what it produced: the
// exact attestation bytes, the sealed share and the epoch transition they
// earn (TestDKGRunsUnderTheAccountBinding — the attempt handed to execution
// carries this account's own id, key epoch and DKG kind). The answer carries
// those same bytes.
func (w *Worker) runDKGAttempt(
	ctx context.Context,
	attempt *account.Attempt,
	manifest *artifacts.AccountManifest,
	control announcement,
	live pairing.Deadline,
	parent time.Time,
) (*pairing.SignerFrame, error) {
	settled, run, err := w.settleLive(ctx, attempt, pairing.ResponseKeyAttestation, control, live, parent, false)
	if err != nil || !run {
		return settled, err
	}

	err = w.ceremonies.Begin(ctx, attempt.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "starting the key generation attempt")
	}

	result, release, err := w.execution.RunDKG(ctx, DKGRequest{Attempt: attempt, Manifest: manifest})

	// Retain the registry slot through every outcome write, including failures.
	defer releaseAttempt(release)

	if err != nil {
		return w.refuseExecution(ctx, attempt, control, err, false)
	}

	// Native work is quiesced, but release still protects the commit window.
	// Persist under a bounded independent context so disconnect cannot discard
	// a completed result.
	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	committed, err := w.ceremonies.Succeed(writeCtx, Outcome{
		AttemptID:  attempt.AttemptID,
		Response:   artifact.SignedResponse(result.Attestation),
		Material:   result.Material,
		EpochState: account.EpochStateAttested,
		AuditEvent: audit.EventTypeKeyAttestationEmitted,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "recording the key generation outcome")
	}

	// From the row, not from the outcome: an attempt that had already gone
	// terminal commits nothing, and answering with an attestation no row holds
	// is exactly what the committed-bytes rule exists to prevent.
	answered, _, err := settle(committed, pairing.ResponseKeyAttestation, control)

	return answered, err
}

// activationRequest reacts to the Hub's announcement of an activation
// self-test for one minimal quorum.
//
// The challenge is used exactly as announced: it is stored as the attempt's
// request and handed to the backend byte for byte. Recomputing it would
// invalidate every self-test signature already produced under it, because the
// challenge's own nonce is what makes it usable once.
//
// While this build announces share restore, a challenge above key epoch zero
// names the state of a transfer try, never an account's own generated key
// (key generation runs at epoch zero only), and goes to the self-test of the
// try instead (trySelfTest); nothing of it reads or writes the account's own
// rows. Without the capability it keeps the account's path, which refuses
// it.
//
// A challenge that does not decode names no account and no epoch to judge
// or answer it under, on either path: it is left unanswered, like every
// request the node cannot judge, and logged as a warning within a budget of
// its own, since a hub can send it as often as it likes.
func (w *Worker) activationRequest(
	ctx context.Context,
	frame announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	challenge, err := artifacts.DecodeActivationChallenge(frame.Canonical)
	if err != nil {
		w.selfTestDrops.undecodableChallenge()

		//nolint:nilerr,nilnil // bytes the hub sent that name nothing to answer under are no failure of the node.
		return nil, nil
	}

	// The frame names the attempt and nothing else; the challenge names the
	// account, the manifest it binds and the epoch it runs under.
	control := frame.forAccount(challenge.AccountID, challenge.AccountManifestHash, challenge.KeyEpoch)

	if challenge.KeyEpoch > 0 && w.restoreAnnounced {
		return w.trySelfTest(ctx, challenge, control, live)
	}

	return w.accountSelfTest(ctx, challenge, control, live)
}

// accountSelfTest adopts and runs the self-test of an account's own key,
// against the account row, its epoch and its manifest's window.
func (w *Worker) accountSelfTest(
	ctx context.Context,
	challenge *artifacts.ActivationChallenge,
	control announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	accountID := ids.AccountID(challenge.AccountID)

	existing, admitted, err := w.accounts.Account(ctx, accountID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account this activation names")
	}

	if !admitted {
		return refuse(pairing.ErrorStaleAttempt,
			"this signer never admitted the account this activation names", control), nil
	}

	refusal := checkActivationChallenge(challenge, existing, control)
	if refusal != nil {
		return refusal, nil
	}

	_, hasEpoch, err := w.ceremonies.Epoch(ctx, accountID, existing.KeyEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account epoch this activation runs under")
	}

	if !hasEpoch {
		return refuse(pairing.ErrorStaleAttempt,
			"this signer holds no epoch to activate for this account", control), nil
	}

	parentExpiry := time.UnixMilli(existing.Manifest.ExpiresAtUnixMs).UTC()

	if !w.now().Before(parentExpiry) {
		return refuse(pairing.ErrorAttemptExpired,
			"the account manifest this activation runs under has expired", control), nil
	}

	attempt, err := w.ceremonies.Adopt(ctx, Adoption{
		AttemptID:    control.AttemptID,
		AccountID:    accountID,
		KeyEpoch:     existing.KeyEpoch,
		Kind:         account.AttemptKindActivation,
		RequestBytes: control.Canonical,
		RequestHash:  challenge.Hash(),
		ExpiresAt:    deadlineOf(control, parentExpiry),
		LiveDeadline: live,
		ParentExpiry: parentExpiry,
	})
	if err != nil || attempt == nil {
		return w.adoptionRefusal(ctx, control, audit.AccountSubject(accountID), challenge.Hash(), err)
	}

	return w.runActivation(ctx, attempt, challenge, control, live, parentExpiry)
}

// checkActivationChallenge validates the announced challenge against this
// signer's own account row: the key profile its suite selects, the
// challenge's own structural rules under that profile, and the axes it must
// bind to -- the attempt the control names, and the account manifest and key
// epoch this signer actually admitted.
func checkActivationChallenge(
	challenge *artifacts.ActivationChallenge, existing *account.Account, control announcement,
) *pairing.SignerFrame {
	profile, ok := keyprofile.For(existing.Suite)
	if !ok {
		return refuse(pairing.ErrorStaleAttempt,
			"this build has no key profile for the account's suite", control)
	}

	err := challenge.Validate(profile)
	if err != nil {
		// Validate does no I/O; any error is a fact about the untrusted
		// challenge bytes, never a storage fault this signer should leave due for a retry.
		return refuse(pairing.ErrorStaleAttempt,
			"the announced activation challenge is malformed", control)
	}

	if challenge.AttemptID != control.AttemptID.UUID() {
		return refuse(pairing.ErrorStaleAttempt,
			"the announced challenge names another attempt than the request does", control)
	}

	if challenge.AccountManifestHash != account.PrefixedHash(existing.AccountManifestHash) ||
		challenge.KeyEpoch != uint64(existing.KeyEpoch) {
		return refuse(pairing.ErrorStaleAttempt,
			"this activation names a manifest or key epoch this signer did not admit", control)
	}

	return nil
}

func (w *Worker) runActivation(
	ctx context.Context,
	attempt *account.Attempt,
	challenge *artifacts.ActivationChallenge,
	control announcement,
	live pairing.Deadline,
	parent time.Time,
) (*pairing.SignerFrame, error) {
	settled, run, err := w.settleLive(ctx, attempt, pairing.ResponseActivationAttestation, control, live, parent, false)
	if err != nil || !run {
		return settled, err
	}

	err = w.ceremonies.Begin(ctx, attempt.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "starting the activation attempt")
	}

	result, release, err := w.execution.RunActivationSelfTest(ctx, ActivationRequest{
		Attempt: attempt, Challenge: challenge, Quorum: control.QuorumSignerIDs,
	})

	// runDKGAttempt's own reasoning: deferred here so it always runs after
	// whichever of refuseExecution's branches or the Succeed write below
	// this invocation actually takes, and needs no parameter threaded into
	// refuseExecution.
	defer releaseAttempt(release)

	if err != nil {
		return w.refuseExecution(ctx, attempt, control, err, false)
	}

	// The quorum signature is persisted WITH the attestation, so the replay of
	// this very response is byte-identical to it. Keeping only the pair would
	// answer a duplicate with a different frame.
	//
	// Its own short-lived context, not the announcement's: the run that
	// produced this result already quiesced its own (RunDKG's own doc). The
	// registry slot this function's own deferred release guards stays open
	// across this write instead, for the identical reason runDKGAttempt's
	// does -- a re-announcement landing between the finished self-test and
	// this commit must still find it busy.
	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	committed, err := w.ceremonies.Succeed(writeCtx, Outcome{
		AttemptID: attempt.AttemptID,
		Response: artifact.Response{
			Canonical:         result.Attestation.Canonical,
			IdentitySignature: result.Attestation.IdentitySignature,
			QuorumSignature:   result.QuorumSignature,
		},
		Material:   nil,
		EpochState: account.EpochStateSelfTested,
		AuditEvent: audit.EventTypeActivationSigned,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "recording the activation outcome")
	}

	answered, _, err := settle(committed, pairing.ResponseActivationAttestation, control)

	return answered, err
}

// trySelfTest answers the hub's request for the self-test of a transfer try
// for one quorum, in one order:
//
//   - a request without a deadline is refused before anything is read;
//   - the self-test stored under the attempt for the same challenge answers
//     from its row when it has ended, and nothing while this process runs it;
//   - the request then takes a place in the gate, which runs one self-test of
//     a try at a time, and a unit of the process's budget, whatever the
//     admission answers; a busy gate or a spent budget answers nothing;
//   - the admission judges it against the node's own rows, refusing it,
//     leaving it unanswered, or adopting it or naming the self-test it
//     stored before, which then runs (runTrySelfTest).
//
// The gate is left only after the run's registry place is released. Every
// request left unanswered is logged within the drop log's budget. A failure
// of the admission is the node's own: the request is left due for the hub's
// repeat, as a failed admission of an account is, and nothing is answered.
func (w *Worker) trySelfTest(
	ctx context.Context,
	challenge *artifacts.ActivationChallenge,
	control announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	if control.DeadlineUnixMs <= 0 {
		return transferRefusal(transfer.Refusal{Expired: false, Reason: transfer.ReasonDeadlineMissing}, control), nil
	}

	answered, done, err := w.storedTrySelfTest(ctx, challenge, control)
	if err != nil || done {
		return answered, err
	}

	if !w.selfTestGate.enter() {
		w.selfTestDrops.drop(transfer.ReasonSelfTestBusy)

		return nil, nil //nolint:nilnil // the hub repeats the request.
	}

	defer w.selfTestGate.leave()

	if !w.selfTestWindow.take(w.now()) {
		w.selfTestDrops.drop(transfer.ReasonSelfTestTooSoon)

		return nil, nil //nolint:nilnil // the hub repeats the request.
	}

	admitted, err := w.trySelfTests.Admit(ctx, TrySelfTestRequest{
		AttemptID: control.AttemptID, Challenge: control.Canonical,
		Quorum: control.QuorumSignerIDs, DeadlineUnixMs: control.DeadlineUnixMs,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "admitting the self-test of a transfer try")
	}

	if admitted.Attempt == nil {
		return w.unadmitted(admitted, control), nil
	}

	return w.runTrySelfTest(ctx, admitted, control, live)
}

// storedTrySelfTest answers a request whose self-test is stored under its
// attempt for the same challenge, and reports whether it did: from the row
// when the self-test ended, and with nothing while this process runs it.
// The row is found by the challenge alone: a frame with the same attempt
// and challenge but another quorum is answered from an ended row as well,
// since the stored answer is the one the attempt already produced. Any
// other request is left to the admission, which answers one with other
// bytes as a reused attempt.
func (w *Worker) storedTrySelfTest(
	ctx context.Context, challenge *artifacts.ActivationChallenge, control announcement,
) (*pairing.SignerFrame, bool, error) {
	stored, _, found, err := w.trySelfTests.Attempt(ctx, control.AttemptID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the self-test under the attempt")
	}

	if !found || stored.RequestHash != challenge.Hash() {
		return nil, false, nil
	}

	if stored.State.Terminal() {
		answered, _, settleErr := settle(stored, pairing.ResponseActivationAttestation, control)

		return answered, true, settleErr
	}

	// A run live in this process answers when it ends.
	return nil, w.relay.Registered(stored.AttemptID), nil
}

// unadmitted answers a request the admission adopted nothing for: the error
// frame of its refusal, or nothing, logged within the drop log's budget.
func (w *Worker) unadmitted(admitted TrySelfTestAdmission, control announcement) *pairing.SignerFrame {
	if admitted.Refusal != nil {
		return transferRefusal(*admitted.Refusal, control)
	}

	w.selfTestDrops.drop(admitted.Silent)

	return nil
}

// runTrySelfTest runs one admitted self-test of a transfer try and stores
// what it produced. The run's request is the stored row's: its challenge,
// its quorum sorted by id -- whose first member receives the signature, so
// every member agrees on it whatever order a frame named them in -- and its
// deadlines. A self-test whose try went before it began, or before its
// result was stored, answers nothing: its result is dropped, and the drop
// is logged within the drop log's budget.
func (w *Worker) runTrySelfTest(
	ctx context.Context,
	admitted TrySelfTestAdmission,
	control announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	attempt := admitted.Attempt

	settled, run, err := w.settleLive(ctx, attempt, pairing.ResponseActivationAttestation, control, live,
		admitted.ParentExpiresAt, true)
	if err != nil || !run {
		return settled, err
	}

	challenge, err := artifacts.DecodeActivationChallenge(attempt.RequestBytes)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the self-test's stored challenge")
	}

	err = w.trySelfTests.Begin(ctx, attempt.AttemptID)
	if errors.Is(err, transfer.ErrTryGone) {
		w.selfTestDrops.drop(transfer.ReasonTryGone)

		return nil, nil //nolint:nilnil // the try went, and its self-test with it.
	}

	if err != nil {
		return nil, werr.Wrapf(err, "starting the self-test of a transfer try")
	}

	result, release, err := w.execution.RunTrySelfTest(ctx, ActivationRequest{
		Attempt: attempt, Challenge: challenge, Quorum: admitted.Quorum,
	})

	// runActivation's reasoning: released after whichever write below runs.
	defer releaseAttempt(release)

	if err != nil {
		return w.refuseExecution(ctx, attempt, control, err, true)
	}

	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	committed, err := w.trySelfTests.Succeed(writeCtx, attempt.AttemptID, artifact.Response{
		Canonical:         result.Attestation.Canonical,
		IdentitySignature: result.Attestation.IdentitySignature,
		QuorumSignature:   result.QuorumSignature,
	})
	if errors.Is(err, transfer.ErrTryGone) {
		w.selfTestDrops.drop(transfer.ReasonTryGone)

		return nil, nil //nolint:nilnil // the try went, and its self-test with it.
	}

	if err != nil {
		return nil, werr.Wrapf(err, "recording the self-test outcome of a transfer try")
	}

	answered, _, err := settle(committed, pairing.ResponseActivationAttestation, control)

	return answered, err
}

// adoptionRefusal records identifier reuse with changed bytes as a hash-only
// security event. An inadmissible replacement is a refusal, not a new native run.
//
// A still-live sibling yields retryable CONTROL_OVERLOAD; a non-remintable
// terminal sibling yields STALE_ATTEMPT. Keeping those answers distinct avoids
// permanently rejecting work blocked only by a sibling still finishing.
// Other failures remain available to the runtime's retry path.
func (w *Worker) adoptionRefusal(
	ctx context.Context,
	control announcement,
	subject audit.Subject,
	requestHash string,
	cause error,
) (*pairing.SignerFrame, error) {
	switch {
	case errors.Is(cause, errorz.AccountStateInvalid):
		return refuse(pairing.ErrorAccountStateInvalid,
			"this account is terminal and accepts no further attempt", control), nil
	case errors.Is(cause, account.ErrAttemptConflict):
		err := w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, requestHash, w.now())
		if err != nil {
			return nil, werr.Wrapf(err, "recording the attempt conflict")
		}

		// STALE_ATTEMPT stays explicit: the guard names a DOMAIN sentinel,
		// and whether its chain also carries an errorz classification is the
		// service's choice, not something this layer can derive a code from.
		return refuse(pairing.ErrorStaleAttempt,
			"this attempt identifier was already adopted for different input", control), nil
	case errors.Is(cause, account.ErrAttemptStillLive):
		// Before ErrAttemptNotRemintable, which this cause also carries: the
		// narrower sentinel is the one that names a condition that ends by
		// itself.
		return refuse(pairing.ErrorControlOverload,
			"this account epoch's previous attempt is still finishing; retry this control", control), nil
	case errors.Is(cause, account.ErrAttemptNotRemintable):
		// Explicit STALE_ATTEMPT, for the domain-sentinel reason beside the
		// ErrAttemptConflict arm above.
		return refuse(pairing.ErrorStaleAttempt,
			"this account epoch's attempt cannot be replaced by a fresh identifier", control), nil
	case cause == nil:
		// The adoption port answered (nil, nil): no attempt and no reason.
		// Reported as a defect of this process rather than returned as the nil
		// error it is, because a nil here would make the announcement silence
		// the Hub reads as "nothing to say" and redelivers forever.
		return nil, werr.Wrapf(errorz.BackendFailure, "adopting the attempt produced neither a row nor a reason")
	default:
		return nil, cause
	}
}

// settleLive answers for an attempt that is already over, and expires one
// whose window has closed.
//
// Local expiry is the only way an attempt becomes terminal HERE, on the
// control lane, without a protocol error saying so. The Hub's own
// end-of-attempt statement, CeremonyAbort, travels the MPC lane instead and
// reaches the run directly (relayplane.go's Worker.Abort), never through
// this control-side settle -- and an account the Hub failed still announces
// nothing at all on this lane, so this signer never infers a failure from
// silence here.
//
// A run decision uses the loaded snapshot and may become stale during resolution.
// Relay.Open performs the final fresh-row check before registering native work.
//
// An expired self-test of a transfer try (ofTry) is ended through the
// self-tests of tries; every other attempt through the ceremony attempts.
func (w *Worker) settleLive(
	ctx context.Context,
	attempt *account.Attempt,
	class pairing.ResponseClass,
	control announcement,
	live pairing.Deadline,
	parent time.Time,
	ofTry bool,
) (*pairing.SignerFrame, bool, error) {
	settled, run, err := settle(attempt, class, control)
	if err != nil || !run {
		return settled, false, err
	}

	if _, registered := w.relay.attemptFor(attempt.AttemptID); registered {
		// Renewals update the in-memory lease, not the stored deadline. Treating
		// that stale deadline as expiry could admit another run over the same
		// share. Registration remains authoritative until release or abort;
		// lease cancellation alone does not unregister an attempt.
		return nil, true, nil
	}

	over, err := expired(attempt, announcedDeadline(control, live), parent, w.now())
	if err != nil {
		return nil, false, err
	}

	if !over {
		return nil, true, nil
	}

	recorded, err := w.failNative(ctx, attemptRow{attemptID: attempt.AttemptID, kind: attempt.Kind, ofTry: ofTry},
		account.AttemptStateExpired, account.ReasonAttemptExpired)
	if err != nil {
		return nil, false, werr.Wrapf(err, "expiring the attempt whose deadline passed")
	}

	if !recorded {
		// A relay refusal or the shutdown moved this row terminal between the
		// read above and this write, and answered with the reason it recorded.
		// Answering ATTEMPT_EXPIRED as well would tell the Hub two stories
		// about one attempt.
		return nil, false, nil
	}

	return refuse(pairing.ErrorAttemptExpired, "this attempt's deadline has passed", control), false, nil
}
