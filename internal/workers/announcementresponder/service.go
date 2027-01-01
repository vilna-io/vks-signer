package announcementresponder

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Vaults is the vault half of the control plane: what a Hub-announced vault
// manifest commits.
type Vaults interface {
	Announce(ctx context.Context, manifest artifacts.VaultManifest) (*vault.Vault, error)
}

// VaultVersions is the later-version half of the vault plane: what a hub's
// proposal of a later version, a vault's lineage and a notice of where a
// version stands commit. Each answers
// what it did, which this worker logs; only a proposal can carry a stored
// decision to answer with.
type VaultVersions interface {
	Invited(ctx context.Context, manifest artifacts.VaultManifest) (vault.Handled, error)
	Lineage(ctx context.Context, vaultID ids.VaultID, entries []artifacts.LineageEntry) (vault.Handled, error)
	Notice(ctx context.Context, notice pairing.VaultNotice) (vault.Handled, error)
}

// VersionReader resolves a vault version by its own hash: the first version
// from the vault row, a later one from the versions this signer stored; and
// reads this signer's chain of final versions of a vault, which the lineage
// of a certificate is placed against.
//
// It exists to discharge artifact.CheckAccountManifest's wall-clock check
// before an account manifest is ever admitted, and to supply the certificate
// checks' own local half (domain/artifact.Local.Vault): neither vks-core nor
// accountservice.Admit reads a clock or holds a second copy of the vault
// manifest, so this ingress is where both obligations land. The lookup is by
// hash rather than by vault id because that is the one thing an
// AccountManifest or an AccountCertificate ever names, and the version it
// names is the one the account was created under.
type VersionReader interface {
	VersionByHash(ctx context.Context, vaultHash string) (vault.Version, bool, error)
	Chain(ctx context.Context, vaultID ids.VaultID) ([]vault.Version, error)
}

// Accounts is the local account projection every control reads to settle what
// this signer already holds.
//
// Admission is NOT here: an account and the Hub's first attempt over it are
// one commitment, and splitting them across two calls would let a refused
// attempt leave an admitted account behind. Admissions.Start owns both.
type Accounts interface {
	Account(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
}

// Ceremonies is the account-epoch half: the attempts adopted against one
// account epoch and the certificate that activates it.
type Ceremonies interface {
	Attempts
	Certification

	Epoch(ctx context.Context, accountID ids.AccountID, keyEpoch int64) (*account.Epoch, bool, error)
	QuarantinePendingMaterial(ctx context.Context) error
}

// Admissions is the whole local commitment of one account-manifest
// announcement: the account, its first epoch and the Hub-minted attempt over
// them, in ONE transaction.
//
// It is a port of its own, and not a method of Ceremonies, because the two are
// one commitment: admitted first and adopted after, a refused attempt would
// leave a PROVISIONING account holding the vault's one key-generation slot and
// a place under the manager's ceiling that nothing would ever release.
type Admissions interface {
	// Start reports the adopted attempt. A refusal anywhere inside it leaves
	// no account, no epoch and no attempt row behind.
	Start(
		ctx context.Context,
		foundation Foundation,
		adoption Adoption,
	) (*account.Attempt, error)
}

// Transfers admits the runs of a change of access: it judges a change frame
// on the node's own records and stores the run it admits, and reports what
// the admission came to. A refusal and a repeat store nothing.
//
// StoreChange stores what a finished run produced, after judging again that
// the run may still store it, and returns the run's row as it left it: the
// run succeeded with its attestation, ended with the failure of that
// judgement, or ended meanwhile by something else.
//
// JudgeSelfTest judges a request for the self-test of a change's new shares
// on the node's records with nothing locked or written, up to the rules the
// process's own bounds come after; AdmitSelfTest judges it again under the
// locks and stores the self-test it admits. Each reports a refusal, a repeat
// answered from the stored self-test, a live self-test of the account at the
// same key epoch, or, from AdmitSelfTest only, the self-test it stored.
//
// AcceptDraft judges a draft of an account's certificate above key epoch
// zero and answers the rule it failed or the node's acceptance of it, the
// bytes of the acceptance it stored, after the unit that stored it
// committed.
//
// TakeFinal judges a final certificate of an account at any key epoch and
// answers the reason it is not stored or the node's statement that it stored
// it, as the unit that stored it committed it.
type Transfers interface {
	AdmitChange(ctx context.Context, frame transfer.ChangeFrame) (transfer.Admitted, error)
	StoreChange(ctx context.Context, outcome transfer.ChangeOutcome) (*account.Attempt, error)
	JudgeSelfTest(ctx context.Context, request transfer.SelfTestRequest) (transfer.SelfTestAdmitted, error)
	AdmitSelfTest(ctx context.Context, request transfer.SelfTestRequest) (transfer.SelfTestAdmitted, error)
	AcceptDraft(
		ctx context.Context, accountID ids.AccountID, draft *artifacts.AccountCertificate,
	) (transfer.Accepted, error)
	TakeFinal(
		ctx context.Context, accountID ids.AccountID, final *artifacts.AccountCertificate,
	) (transfer.Final, error)
}

// Identity is the node's own public identity; the worker reads its signer id
// to refuse a self-test whose quorum does not name the node before anything
// of it is stored.
type Identity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
}

// Attempts is one adopted attempt's life, from the Hub's identifier to the
// terminal row a reannouncement is answered from.
type Attempts interface {
	Adopt(ctx context.Context, adoption Adoption) (*account.Attempt, error)
	Attempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error)
	Begin(ctx context.Context, attemptID ids.AttemptID) error
	Succeed(ctx context.Context, outcome Outcome) (*account.Attempt, error)
	// Fail reports whether THIS call recorded the terminal transition. False
	// with a nil error means the row was already terminal and its own reason
	// stands, so the caller has nothing left to tell the Hub about it; an
	// identifier this signer never adopted is an ERROR, not a false — the two
	// are different facts and FailSigning answers them the same way.
	Fail(
		ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, failure account.AttemptFailure,
	) (bool, error)
}

// Certification is the two rounds that turn a verified certificate into an
// active account.
type Certification interface {
	Accept(ctx context.Context, certification CertificateAcceptance) (*account.CertificateRow, error)
	Activate(ctx context.Context, activation Activation) error
}

// Closer applies the Hub's own terminal statement about one account.
//
// It is a port beside Ceremonies rather than a method of it because a closure
// is not a ceremony: it retires the account the ceremonies run under, and the
// one transaction that owns that decision lives in the account service.
type Closer interface {
	Close(
		ctx context.Context,
		accountID ids.AccountID,
		manifestHash string,
	) (Closure, error)
}

// Transactions is the intent half: what the manager decided, and what this
// signer stored about it.
type Transactions interface {
	Signings

	Announce(
		ctx context.Context,
		candidate *transactiondomain.Transaction,
	) (*transactiondomain.Transaction, error)
	Get(ctx context.Context, intentID ids.IntentID) (*transactiondomain.Transaction, bool, error)
}

// Signings is the signing half: the adopted attempt and its outcome. It is a
// separate port because the two halves answer to two different announcements —
// a decision request never signs, and a signing attempt never decides.
type Signings interface {
	AdoptSigning(ctx context.Context, adoption SigningAdoption) (*account.Attempt, error)
	BeginSigning(ctx context.Context, attemptID ids.AttemptID) error
	CompleteSigning(ctx context.Context, outcome SigningCompletion) error
	CompleteParticipation(ctx context.Context, intentID ids.IntentID, attemptID ids.AttemptID) error
	// FailSigning reports whether THIS call recorded the terminal transition,
	// exactly as Attempts.Fail does for a ceremony — including that an
	// unknown identifier is an error rather than a false.
	FailSigning(
		ctx context.Context,
		attemptID ids.AttemptID,
		state account.AttemptState,
		failure account.AttemptFailure,
	) (bool, error)
}

// Evidence appends one link of the append-only audit chain in a transaction of
// its own. It is separate from the app services' own appenders because the
// events this worker records stand alone: a Hub that contradicts itself
// commits nothing, so there is no transition for the evidence to ride along
// with.
type Evidence interface {
	Record(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) error
}

// Worker reacts to Hub control announcements from committed local state. The
// package doc states the rules it holds to.
type Worker struct {
	vaults         Vaults
	versions       VaultVersions
	acceptedVaults VersionReader
	accounts       Accounts
	admissions     Admissions
	transfers      Transfers
	ceremonies     Ceremonies
	transactions   Transactions
	evidence       Evidence
	execution      AttemptExecution
	closer         Closer
	identity       Identity
	relay          *Relay
	chains         chain.Set
	now            func() time.Time

	// selfTestGate and selfTestWindow are the process's bounds on the
	// self-tests of changes: one at a time, and a budget of admissions per
	// interval (selftest.go).
	selfTestGate   selfTestGate
	selfTestWindow *frameWindow

	// vaultFrames counts the vault-version frames not taken as ordinary
	// work, for the budget of their log lines.
	vaultFrames atomic.Int64

	// selfTestDrops counts the frames left unanswered that a hub can send as
	// often as it likes, for the budget of their log lines.
	selfTestDrops selfTestDrops
}

// Dependencies is Worker's constructor argument. It is a struct because ten
// positional parameters of interface types is a call nobody can read, and a
// transposed pair of them would compile.
type Dependencies struct {
	Vaults         Vaults
	Versions       VaultVersions
	AcceptedVaults VersionReader
	Accounts       Accounts
	Admissions     Admissions
	Transfers      Transfers
	Ceremonies     Ceremonies
	Transactions   Transactions
	Evidence       Evidence
	Execution      AttemptExecution
	Closer         Closer
	Identity       Identity
	Relay          *Relay
	Chains         chain.Set
	Now            func() time.Time
}

func New(deps Dependencies) *Worker {
	return &Worker{
		vaults:         deps.Vaults,
		versions:       deps.Versions,
		acceptedVaults: deps.AcceptedVaults,
		accounts:       deps.Accounts,
		admissions:     deps.Admissions,
		transfers:      deps.Transfers,
		ceremonies:     deps.Ceremonies,
		transactions:   deps.Transactions,
		evidence:       deps.Evidence,
		execution:      deps.Execution,
		closer:         deps.Closer,
		identity:       deps.Identity,
		relay:          deps.Relay,
		chains:         deps.Chains,
		now:            deps.Now,

		selfTestGate:   newSelfTestGate(),
		selfTestWindow: newFrameWindow(changeSelfTestBudget, changeSelfTestInterval),

		vaultFrames: atomic.Int64{},
		selfTestDrops: selfTestDrops{
			undecodable: atomic.Int64{}, artifacts: atomic.Int64{}, intents: atomic.Int64{}, dropped: atomic.Int64{},
		},
	}
}

// Announce reacts to one admitted control announcement.
//
// live reports the deadline the runtime CURRENTLY holds for this control, not
// the one the frame carried when the strand picked it up. The Hub extends a
// deadline as an attempt makes progress, and an extension that arrives while
// this call is running would otherwise be invisible to it.
//
// The same held term also reaches ExtendLease here, before Announce judges
// the control by its class -- but this is ONE of two paths that call it, not
// the general one. The control lane coalesces a
// re-announcement of a control the strand is already working
// (heldControl.adopting), so a live attempt whose native run holds its
// control for a whole ceremony is never re-announced INTO Announce again
// until that run ends; the relay lane's own port, MPCReactions.ExtendLease,
// covers that case from admitControl, at the point of coalescing, offered
// through the relay lane rather than called directly because reaching it is
// database work and the reader must never block on business work. What THIS
// call site still reaches is the one case that port cannot: a control freshly
// admitted on a session that has no prior admission of it to coalesce into --
// which is exactly what a reconnecting session's re-announcement of an
// attempt another session still has open produces. A control naming no
// attempt -- a vault invitation -- extends nothing, and ExtendLease is itself
// a no-op for an attempt this process holds no row for, or is not currently
// running.
//
// A nil frame with a nil error means "nothing committed to say": the
// announcement was understood and left due, which is exactly what an
// unanswered control already means to the Hub. An error means the reaction did
// not finish; the runtime logs it and the control stays due too. The
// difference matters only to the log.
func (w *Worker) Announce(
	ctx context.Context,
	control pairing.Control,
	live pairing.Deadline,
) (*pairing.SignerFrame, error) {
	w.extendOnFreshAdmission(ctx, control, live)

	// The announcement carries the correlation a refusal about it may say,
	// starting from what the FRAME declared. Each handler enriches it as soon
	// as its own artifact has decoded.
	about := announced(control)

	switch control.Class {
	case pairing.ControlVaultInvitation:
		return w.vaultInvitation(ctx, about)
	case pairing.ControlAccountManifest:
		return w.accountManifest(ctx, about, live)
	case pairing.ControlActivationRequest:
		return w.activationRequest(ctx, about, live)
	case pairing.ControlAccountCertificate:
		return w.certificate(ctx, about)
	case pairing.ControlTransactionDecision:
		return w.transactionDecision(ctx, about)
	case pairing.ControlSigningAttempt:
		return w.signingAttempt(ctx, about, live)
	case pairing.ControlAccountClosed:
		return w.accountClosed(ctx, about)
	case pairing.ControlVaultRevisionNotice, pairing.ControlVaultLineage:
		return w.vaultRevision(ctx, about)
	default:
		return nil, werr.Wrapf(errorz.BackendFailure, "control class %q is not one this signer handles", control.Class)
	}
}

// AbortNativeAttempts stops admission, aborts native computations and records
// native_state_lost with bounded database work. That failure permits replacement
// within the immutable parent's window; it does not resume lost native state.
//
// Stop must precede the sweep so a call that resolved earlier cannot register
// afterward and retain decrypted material until its lease expires. Each attempt
// is handled independently; restart reconciliation repairs any unfinished work.
func (w *Worker) AbortNativeAttempts(ctx context.Context) error {
	w.relay.Stop()

	var failures []error

	for _, aborted := range w.relay.AbortNativeAttempts() {
		outcome := nativeStateLost()

		_, err := w.failNative(ctx, rowOf(aborted), outcome.state, outcome.failure)
		if err != nil {
			failures = append(failures, err)
		}
	}

	return werr.Wrap(errors.Join(failures...))
}

// QuarantinePendingMaterial is step 7 of the shutdown sequence:
// whatever share was still uncommitted when the process was
// told to stop is quarantined rather than left for the next process to wonder
// about.
func (w *Worker) QuarantinePendingMaterial(ctx context.Context) error {
	err := w.ceremonies.QuarantinePendingMaterial(ctx)
	if err != nil {
		return werr.Wrapf(err, "quarantining pending key material")
	}

	return nil
}

// extendOnFreshAdmission is Announce's half of the reconnect gap ExtendLease
// exists for (see the doc comment above Announce): a control naming no
// attempt extends nothing, and a failure is logged and left for the next
// re-announcement to retry, exactly as a failed reaction is.
func (w *Worker) extendOnFreshAdmission(ctx context.Context, control pairing.Control, live pairing.Deadline) {
	if control.AttemptID.IsZero() {
		return
	}

	err := w.ExtendLease(ctx, control.AttemptID, live.HeldFor(control.AttemptID))
	if err != nil {
		log.Error().Err(err).Str("attempt_id", control.AttemptID.String()).
			Msg("extending a live attempt's lease on fresh admission failed, leaving it at its current term")
	}
}

// attemptRow names the row of one attempt: its id and its kind.
type attemptRow struct {
	attemptID ids.AttemptID
	kind      account.AttemptKind
}

// rowOf is the row of an attempt the registry ended.
func rowOf(aborted *AbortedAttempt) attemptRow {
	return attemptRow{attemptID: aborted.AttemptID, kind: aborted.Kind}
}

// failNative records one attempt's terminal state through the service that
// owns its row, the service of its kind, and reports whether THIS call is the
// one that recorded it. Each service commits the transition in one
// transaction of its own.
func (w *Worker) failNative(
	ctx context.Context, row attemptRow, state account.AttemptState, failure account.AttemptFailure,
) (bool, error) {
	attemptID := row.attemptID

	if row.kind == account.AttemptKindSigning {
		recorded, err := w.transactions.FailSigning(ctx, attemptID, state, failure)
		if err != nil {
			return false, werr.Wrapf(err, "ending the signing attempt")
		}

		return recorded, nil
	}

	recorded, err := w.ceremonies.Fail(ctx, attemptID, state, failure)
	if err != nil {
		return false, werr.Wrapf(err, "ending the ceremony attempt")
	}

	return recorded, nil
}

// settle answers for an attempt whose work is already over, and reports
// whether the caller should run it.
//
// It is the whole of this node's answer to a re-announced attempt in one
// place, because every class asks the same question of it: has it already
// produced its answer, and if not, why can it never produce one?
//
// Three outcomes, not two. A SUCCEEDED attempt with no stored response is a
// participation that finished without producing one -- the quorum member of a
// signature who is not the designated result party -- and the honest answer to
// that is nothing at all: it is over, and it has nothing to say. A terminal
// attempt without a result is answered with the verdict its row earns
// (attemptVerdict); a pending or running one is the caller's to run.
func settle(
	attempt *account.Attempt,
	class pairing.ResponseClass,
	control announcement,
) (*pairing.SignerFrame, bool, error) {
	//nolint:exhaustive // the default arm is every terminal state without a result, and any state this build does not declare.
	switch attempt.State {
	case account.AttemptStateSucceeded:
		if len(attempt.ResponseBytes) == 0 {
			return nil, false, nil
		}

		answered, decodeErr := answerAttempt(class, attempt.ResponseBytes)

		return answered, false, decodeErr

	case account.AttemptStatePending, account.AttemptStateRunning:
		return nil, true, nil

	default:
		return answerFrame(control.subject, attemptVerdict(attempt, frameOf(attempt))), false, nil
	}
}

// expired reports whether an adopted attempt's window has closed.
//
// The rule itself is the domain's (account.Attempt.EffectiveDeadline), because
// the two lazy expiries in the application layer judge a sibling by exactly
// the same three terms and a second copy of it here is how the two would
// drift.
func expired(attempt *account.Attempt, announced int64, parent time.Time, now time.Time) (bool, error) {
	deadline, err := attempt.EffectiveDeadline(announced, parent)
	if err != nil {
		return false, werr.Wrapf(err, "judging this attempt's window")
	}

	return !now.Before(deadline), nil
}

// deadlineOf caps the announced attempt deadline by its immutable parent
// window. With no announced deadline, it uses the parent's expiry. A replacement
// identifier must not extend the vault, account or intent's original window.
func deadlineOf(control announcement, parent time.Time) time.Time {
	if control.DeadlineUnixMs <= 0 {
		return parent
	}

	announced := time.UnixMilli(control.DeadlineUnixMs).UTC()
	if announced.After(parent) {
		return parent
	}

	return announced
}

// announcedDeadline is the Hub's CURRENT word about this control's deadline:
// the value the bounded lane holds, which a coalesced re-announcement updates
// while this reaction is running, falling back to the frame this reaction was
// handed.
func announcedDeadline(control announcement, live pairing.Deadline) int64 {
	if live == nil {
		return control.DeadlineUnixMs
	}

	held, ok := live(control.AttemptID)
	if !ok || held < control.DeadlineUnixMs {
		return control.DeadlineUnixMs
	}

	return held
}

// vaultManifestOf resolves the vault version an account manifest, activation
// challenge or certificate is checked against: the version this signer holds
// as a vault under the hash the announcement names. That is a version on its
// chain — the first version of an accepted or joined vault, or a later
// version it stored as final — or the first version of a vault it was
// invited to and did not accept, which admission refuses as it always did.
// A hash this signer never stored, a later version that is not final and the
// first version of a vault it is still joining all resolve to nil, which
// every caller reads as "no vault this signer accepted" and which fails every
// comparison it is put to closed rather than open.
func (w *Worker) vaultManifestOf(ctx context.Context, vaultHash string) (*vault.Version, error) {
	version, found, err := w.acceptedVaults.VersionByHash(ctx, vaultHash)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the vault version an announcement names")
	}

	held := &version
	if !found || !version.HeldAsVault() {
		held = nil // callers read nil as "this signer holds no vault under that hash"
	}

	return held, nil
}
