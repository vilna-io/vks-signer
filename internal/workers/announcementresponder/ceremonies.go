package announcementresponder

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// accountManifest validates announcement bindings, the accepted vault and the
// account window, then adopts the announced DKG attempt and persists its result.
// Admission owns suite, capacity and vault-exclusivity checks inside its
// transaction; native computation remains behind the execution interface.
//
// A frame above key epoch zero names no key generation: it is a change of
// access (changeManifest), whatever its manifest says.
func (w *Worker) accountManifest(
	ctx context.Context,
	frame announcement,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	if frame.KeyEpoch > 0 {
		return w.changeManifest(ctx, frame)
	}

	// The frame names its attempt whole, so bytes that do not decode are
	// refused under it, as a change refuses them.
	manifest, err := artifacts.DecodeAccountManifest(frame.Canonical)
	if err != nil {
		//nolint:nilerr // bytes the hub sent that do not decode are refused, and are no failure of the node.
		return refuse(pairing.RefusalReasonCheckFailed, "the account manifest does not decode", frame), nil
	}

	refusal := checkAnnouncedBinding(*manifest, frame)
	if refusal != nil {
		return refusal, nil
	}

	// The frame's own axes and the manifest's agree from here on; the answer
	// names the session the frame names.
	control := frame

	accepted, err := w.vaultManifestOf(ctx, manifest.VaultHash)
	if err != nil {
		return nil, err
	}

	if accepted == nil {
		refusal, err = w.refuseVersionNeverFinal(ctx, manifest.VaultHash, control)
		if err != nil || refusal != nil {
			return refusal, err
		}
	}

	refusal = checkAccountManifest(*manifest, accepted, control, w.now())
	if refusal != nil {
		return refusal, nil
	}

	return w.runDKG(ctx, accepted, manifest, control, live)
}

// refuseVersionNeverFinal refuses a manifest naming a vault version this
// signer holds as one that never becomes final -- withdrawn (rejected,
// revoked or replaced by a sibling) or expired before every participant
// accepted it: check_failed, not a version it is behind on.
func (w *Worker) refuseVersionNeverFinal(
	ctx context.Context, vaultHash string, control announcement,
) (*pairing.SignerFrame, error) {
	version, found, err := w.acceptedVaults.VersionByHash(ctx, vaultHash)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the vault version an announcement names")
	}

	if found && (version.Status == vault.VersionStatusWithdrawn || version.Status == vault.VersionStatusExpiredOnly) {
		return refuse(pairing.RefusalReasonCheckFailed,
			"this account manifest names a vault version that never becomes final", control), nil
	}

	return nil, nil //nolint:nilnil // a version that may still become final; the manifest is judged on.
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
// frame touches nothing at all. The refusal names the session the FRAME
// names: that is the subject the hub delivered, whatever the manifest inside
// it says.
func checkAnnouncedBinding(
	manifest artifacts.AccountManifest, frame announcement,
) *pairing.SignerFrame {
	if frame.AccountID != ids.AccountID(manifest.AccountID) {
		return refuse(pairing.RefusalReasonCheckFailed,
			"this announcement names an account other than the manifest it carries", frame)
	}

	if frame.KeyEpoch != manifest.KeyEpoch {
		return refuse(pairing.RefusalReasonCheckFailed,
			"this announcement names a key epoch other than the manifest it carries", frame)
	}

	return nil
}

// checkAccountManifest requires an accepted vault and an unexpired account
// manifest before touching stored state.
//
// A missing vault must remain a missing-row error, not a zero-value manifest:
// the zero manifest's publicly computable hash would otherwise let an account
// claim a vault this signer never accepted. Success guarantees a non-nil vault.
//
// A manifest names its vault version by hash alone, so a hash this signer
// does not hold as a vault cannot be told from a version it has not received
// yet: both are a version it does not hold as final. A first version its
// managers have not decided is a version they have not decided.
func checkAccountManifest(
	manifest artifacts.AccountManifest, accepted *vault.Version, control announcement, now time.Time,
) *pairing.SignerFrame {
	if accepted == nil {
		return lacking(heldVersionBehind,
			"this account manifest names no vault version this signer holds as final", control)
	}

	if accepted.Sequence == 0 && accepted.Status == vault.VersionStatusPending {
		return lacking(heldVersionUndecided,
			"this account manifest names a vault this signer's managers have not decided", control)
	}

	err := artifact.CheckAccountManifest(manifest, accepted.Manifest, now)
	if err == nil {
		return nil
	}

	if errors.Is(err, artifact.ErrManifestExpired) {
		return refuse(pairing.RefusalReasonAttemptFailed,
			"this account manifest's window has elapsed", control)
	}

	if errors.Is(err, artifact.ErrKeyEpochUnsupported) {
		return refuse(pairing.RefusalReasonCheckFailed, "this account manifest cannot be admitted", control)
	}

	return refuse(pairing.RefusalReasonCheckFailed,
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
		return refuse(pairing.RefusalReasonCheckFailed,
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
		return refuse(pairing.RefusalReasonCheckFailed,
			"this account is terminal and accepts no further ceremony work", control), nil
	case errors.Is(cause, errorz.VaultNotParticipant):
		return lacking(heldNoSeat, "this signer holds no seat in the vault version of this account", control), nil
	case errors.Is(cause, errorz.SignerMaxAccountsReached):
		return refuse(pairing.RefusalReasonAccountLimit,
			"admitting this account would exceed this signer's limit of accounts", control), nil
	case errors.Is(cause, errorz.VaultStateInvalid),
		errors.Is(cause, errorz.VaultNotFound),
		errors.Is(cause, errorz.AccountSuiteUnsupported),
		errors.Is(cause, errorz.AccountAddressFormatUnsupported),
		errors.Is(cause, errorz.SignerNotFound),
		errors.Is(cause, errorz.AccountManifestInvalid):
		return refuse(pairing.RefusalReasonCheckFailed, "this account manifest cannot be admitted", control), nil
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
	settled, run, err := w.settleLive(ctx, attempt, pairing.ResponseKeyAttestation, control, live, parent)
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
		return w.refuseExecution(ctx, attempt, control, err)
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

// activationRequest reacts to the Hub's announcement of a self-test for one
// minimal quorum: of a key generation's shares at key epoch zero, and of a
// change's new shares above it. Both take one path:
//
//   - the challenge is decoded; one that does not decode names no account and
//     no epoch to judge or answer it under: it is left unanswered, like
//     every request the node cannot judge, and logged as a warning within a
//     budget of its own, since a hub can send it as often as it likes;
//   - the quorum must be strictly ascending by signer id bytes and name this
//     node, else the request is refused check_failed before anything of it
//     is stored, any share is opened or any count is taken. Its order is the
//     hub's word, and its first member is the result party: it is never
//     sorted;
//   - the request is then judged and stored by what the challenge's key
//     epoch names (accountSelfTest, changeSelfTest), and runs and is
//     answered by runSelfTest.
//
// The challenge is used exactly as announced: it is stored as the attempt's
// request and handed to the backend byte for byte. Recomputing it would
// invalidate every self-test signature already produced under it, because the
// challenge's own nonce is what makes it usable once.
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
	// account it runs for.
	control := frame.forAttempt(challenge.AccountID)

	if !ids.StrictlyAscending(control.QuorumSignerIDs) {
		return refuse(pairing.RefusalReasonCheckFailed,
			"this self-test's quorum is not strictly ascending", control), nil
	}

	self, err := w.identity.Metadata(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "reading this signer's identity")
	}

	if !slices.Contains(control.QuorumSignerIDs, self.SignerID) {
		return refuse(pairing.RefusalReasonCheckFailed,
			"this self-test's quorum does not name this signer", control), nil
	}

	if challenge.KeyEpoch > 0 {
		return w.changeSelfTest(ctx, challenge, control)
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
		return lacking(heldNoSeat, "this signer never admitted the account this activation names", control), nil
	}

	refusal := checkActivationChallenge(challenge, existing, control)
	if refusal != nil {
		return refusal, nil
	}

	refusal, err = w.heldSelfTestShare(ctx, existing, control)
	if err != nil || refusal != nil {
		return refusal, err
	}

	parentExpiry := time.UnixMilli(existing.Manifest.ExpiresAtUnixMs).UTC()

	if !w.now().Before(parentExpiry) {
		return refuse(pairing.RefusalReasonAttemptFailed,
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

// heldSelfTestShare answers a self-test of a key epoch whose share this
// signer does not hold, from the epoch row it holds.
func (w *Worker) heldSelfTestShare(
	ctx context.Context, existing *account.Account, control announcement,
) (*pairing.SignerFrame, error) {
	epoch, hasEpoch, err := w.ceremonies.Epoch(ctx, existing.AccountID, existing.KeyEpoch)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account epoch this activation runs under")
	}

	if !hasEpoch {
		return lacking(heldStateBehind, "this signer holds no epoch to activate for this account yet", control), nil
	}

	lack, held := selfTestShare(epoch.State)
	if !held {
		return lacking(lack, "this signer holds no share of the key epoch this activation tests", control), nil
	}

	return nil, nil //nolint:nilnil // the share is held; the self-test goes on.
}

// selfTestShare reports whether an epoch in state holds the share a self-test
// of its key epoch runs with, and what it lacks when it does not: a share the
// key generation has not produced yet, or one the node will not hold -- a
// key generation that failed here, or a share quarantined or retired.
func selfTestShare(state account.EpochState) (heldState, bool) {
	//nolint:exhaustive // the default arm is every state without a share, and any this build does not declare.
	switch state {
	case account.EpochStateAttested, account.EpochStateSelfTested, account.EpochStateActive:
		return heldNoShare, true
	case account.EpochStatePreparing, account.EpochStateMaterialPending:
		return heldStateBehind, false
	default:
		return heldNoShare, false
	}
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
		return refuse(pairing.RefusalReasonCheckFailed,
			"this build has no key profile for the account's suite", control)
	}

	err := challenge.Validate(profile)
	if err != nil {
		// Validate does no I/O; any error is a fact about the untrusted
		// challenge bytes, never a storage fault this signer should leave due for a retry.
		return refuse(pairing.RefusalReasonCheckFailed,
			"the announced activation challenge is malformed", control)
	}

	if challenge.AttemptID != control.AttemptID.UUID() {
		return refuse(pairing.RefusalReasonCheckFailed,
			"the announced challenge names another attempt than the request does", control)
	}

	if challenge.AccountManifestHash != account.PrefixedHash(existing.AccountManifestHash) ||
		challenge.KeyEpoch != uint64(existing.KeyEpoch) {
		return refuse(pairing.RefusalReasonCheckFailed,
			"this activation names a manifest or key epoch this signer did not admit", control)
	}

	return nil
}

// runActivation runs an adopted self-test of a key generation, once
// settleLive found it still to run: answered from its row when it ended, and
// nothing while this process runs it.
func (w *Worker) runActivation(
	ctx context.Context,
	attempt *account.Attempt,
	challenge *artifacts.ActivationChallenge,
	control announcement,
	live pairing.Deadline,
	parent time.Time,
) (*pairing.SignerFrame, error) {
	settled, run, err := w.settleLive(ctx, attempt, pairing.ResponseActivationAttestation, control, live, parent)
	if err != nil || !run {
		return settled, err
	}

	return w.runSelfTest(ctx, attempt, ActivationRequest{
		Attempt: attempt, Challenge: challenge, Quorum: control.QuorumSignerIDs, Under: nil,
	}, account.EpochStateSelfTested, control)
}

// runSelfTest runs a stored self-test and stores what it produced, the one
// run of both kinds of self-test: it begins, signs the challenge with the
// quorum (AttemptExecution.RunActivationSelfTest), and stores the
// attestation with the quorum signature, which only the result party holds,
// as the attempt's success, recorded activation_signed. A key generation's
// self-test moves its epoch to self_tested (epochState); a change's moves no
// epoch and changes no share's state. The answer is built from the row the
// store left. A failure of the native work ends the attempt with the failure
// it earns (refuseExecution).
func (w *Worker) runSelfTest(
	ctx context.Context,
	attempt *account.Attempt,
	request ActivationRequest,
	epochState account.EpochState,
	control announcement,
) (*pairing.SignerFrame, error) {
	err := w.ceremonies.Begin(ctx, attempt.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "starting the activation attempt")
	}

	result, release, err := w.execution.RunActivationSelfTest(ctx, request)

	// runDKGAttempt's own reasoning: deferred here so it always runs after
	// whichever of refuseExecution's branches or the Succeed write below
	// this invocation actually takes, and needs no parameter threaded into
	// refuseExecution.
	defer releaseAttempt(release)

	if err != nil {
		return w.refuseExecution(ctx, attempt, control, err)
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
		EpochState: epochState,
		AuditEvent: audit.EventTypeActivationSigned,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "recording the activation outcome")
	}

	answered, _, err := settle(committed, pairing.ResponseActivationAttestation, control)

	return answered, err
}

// adoptionRefusal records identifier reuse with changed bytes as a hash-only
// security event. An inadmissible replacement is a refusal, not a new native run.
//
// A still-live sibling yields the retryable CONTROL_OVERLOAD; a non-remintable
// terminal sibling is refused check_failed. Keeping those answers distinct avoids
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
		return refuse(pairing.RefusalReasonCheckFailed,
			"this account is terminal and accepts no further attempt", control), nil
	case errors.Is(cause, account.ErrAttemptConflict):
		err := w.evidence.Record(ctx, subject, audit.EventTypeMismatchDetected, requestHash, w.now())
		if err != nil {
			return nil, werr.Wrapf(err, "recording the attempt conflict")
		}

		return refuse(pairing.RefusalReasonCheckFailed,
			"this attempt identifier was already adopted for different input", control), nil
	case errors.Is(cause, account.ErrAttemptStillLive):
		// Before ErrAttemptNotRemintable, which this cause also carries: the
		// narrower sentinel is the one that names a condition that ends by
		// itself.
		return overloaded("this account epoch's previous attempt is still finishing; retry this control", control), nil
	case errors.Is(cause, account.ErrAttemptNotRemintable):
		return refuse(pairing.RefusalReasonCheckFailed,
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
func (w *Worker) settleLive(
	ctx context.Context,
	attempt *account.Attempt,
	class pairing.ResponseClass,
	control announcement,
	live pairing.Deadline,
	parent time.Time,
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

	recorded, err := w.failNative(ctx, attemptRow{attemptID: attempt.AttemptID, kind: attempt.Kind},
		account.AttemptStateExpired, account.AttemptFailureDeadlinePassed)
	if err != nil {
		return nil, false, werr.Wrapf(err, "expiring the attempt whose deadline passed")
	}

	if !recorded {
		// A relay refusal or the shutdown moved this row terminal between the
		// read above and this write, and answered with the failure it
		// recorded. Answering as well would tell the Hub two stories about
		// one attempt.
		return nil, false, nil
	}

	return refuse(pairing.RefusalReasonAttemptFailed, "this attempt's deadline has passed", control), false, nil
}
