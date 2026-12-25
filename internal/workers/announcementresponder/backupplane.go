package announcementresponder

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// restoreFrameBudget is how many restore requests, and apart from them how
// many restore bundles, the node hands the transfers within
// restoreFrameInterval, whatever session they arrive on; the rest are
// dropped unanswered until an earlier one's interval has passed. The window
// belongs to the process, so a hub that reconnects starts from what it
// spent. A request whose target version the node holds no seat in, or no
// longer holds as its current final one, is answered with a refusal the node
// signs afresh each time, since there is no try to store it under; a bundle
// of a new try costs a ciphertext verification even when its parts are
// refused, and a full restore when they are not. Without these bounds a hub
// could make the node sign or verify as fast as it sends. An honest hub asks
// an issuer once per seat being restored and per try, and hands a new holder
// one bundle per try, far fewer than this.
const (
	restoreFrameBudget   = 128
	restoreFrameInterval = 30 * time.Second
)

// inventoryRequestBudget is how many inventory requests the node hands the
// backup rounds within backup.InventoryInterval, whatever session they
// arrive on; the rest are dropped unanswered (inventory_too_soon) until an
// earlier one's interval has passed, and the hub repeats a request it still
// needs. Each request reads the node's memory of a vault and up to one list
// of copies, so without the bound a hub could make the node read as fast as
// it sends. A hub asks for a list when it plans a restore, far less often.
const inventoryRequestBudget = 128

// frameWindow counts the frames of one kind taken within the last interval,
// at most budget of them. Sessions of the process take from it concurrently.
type frameWindow struct {
	mu       sync.Mutex
	budget   int
	interval time.Duration
	taken    []time.Time
}

//nolint:unparam // each window's interval is its own constant; that they agree today is no rule.
func newFrameWindow(budget int, interval time.Duration) *frameWindow {
	return &frameWindow{mu: sync.Mutex{}, budget: budget, interval: interval, taken: make([]time.Time, 0, budget)}
}

// take counts one frame at now, reporting false when the window is full. An
// entry stamped after now -- the clock stepped back -- counts as expired, so
// a step of the clock cannot keep the window full.
func (w *frameWindow) take(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	kept := w.taken[:0]
	for _, at := range w.taken {
		if !at.After(now) && now.Sub(at) < w.interval {
			kept = append(kept, at)
		}
	}

	w.taken = kept
	if len(w.taken) >= w.budget {
		return false
	}

	w.taken = append(w.taken, now)

	return true
}

// Restores is the node's part in restores of seats: Issue answers the hub's
// request for the node's part as an issuer, resolving the new holder's key
// through directory, and Restore answers the bundle a seat's new holder
// restores the seat's share from. Each answers the outcome of the frame --
// a signed part (with the copy it was made from when asked), a signed
// attestation, a refusal answered with an error frame, or nothing -- and an
// error for the node's own failure, after which the frame repeated is
// handled again. An error beside a Refusal leaves the refusal standing.
//
// Implemented by internal/app/transferservice.Transfers, through the
// composition root.
type Restores interface {
	Issue(ctx context.Context, req pairing.RestoreRequest, directory Directory) (transfer.Outcome, error)
	Restore(ctx context.Context, bundle pairing.RestoreBundle) (transfer.Outcome, error)
}

// BackupRounds is the node's part in the backup rounds a hub runs: one stage
// per frame class. Each answers the outcome of the frame -- the signed
// artifact to send, a refusal of the frame, or neither when there is nothing
// to send -- and an error for the node's own failure, after which the same
// frame repeated is handled again.
//
// Inventory answers the hub's inventory request for the copies the node
// holds of one account of one vault: the list, or no list and the reason it
// lists nothing (not_member, inventory_too_large), or an error for the
// node's own failure.
//
// Implemented by internal/app/backupservice.Rounds.
type BackupRounds interface {
	Start(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error)
	Verify(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error)
	Confirm(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error)
	Inventory(
		ctx context.Context, vaultID ids.VaultID, accountID ids.AccountID,
	) (*pairing.InventoryList, transfer.Reason, error)
}

// RecoveryKeys is the node's recovery keys: IssueDue issues the keys that are
// due, handling at most limit vaults per pass, and Newest hands out the
// newest key of every vault the node would still issue one for. Both may
// return keys beside an error, which names the vaults that failed.
//
// Implemented by internal/app/backupservice.Keys.
type RecoveryKeys interface {
	IssueDue(ctx context.Context, limit int) ([]backup.OwnKey, error)
	Newest(ctx context.Context) ([]backup.OwnKey, error)
}

// BackupSession is the backup plane of one session, as the session's backup
// strand drives it, one call at a time. Besides the frames of backup rounds
// the strand hands it the hub's aborts of attempts, as try aborts, the
// frames of restores of seats and the hub's inventory requests.
//
// Handle hands one backup frame to its stage and returns the frame to send,
// if any, with the verdict the strand logs: a refused frame may still be
// answered, with the error frame naming its attempt. An error is the node's
// own failure, and may come beside an answer that stands. KeyPass issues the
// recovery keys that are due and announces on the session each key the
// session has not announced yet.
type BackupSession interface {
	Handle(ctx context.Context, frame pairing.BackupFrame) (*pairing.SignerFrame, pairing.FrameVerdict, error)
	KeyPass(ctx context.Context) error
}

// BackupPlaneParams is NewBackupPlane's argument. Announced reports whether
// this build's hello announces share backups, and Restore whether it
// announces share restore; Now is the clock the budgets of restore frames
// and inventory requests run on.
type BackupPlaneParams struct {
	Announced bool
	Restore   RestoreAnnouncement
	Rounds    BackupRounds
	Keys      RecoveryKeys
	Transfers Transfers
	Restores  Restores
	Now       func() time.Time
}

// BackupPlane is how the node takes part in share backups through whichever
// session is attached: each session attaches its own backup session, which
// remembers the keys it announced in that session and nothing else.
//
// Until the hello announces share backups the plane takes no part at all: it
// drops every backup frame without a word, issues no key and announces none.
// A hub that sends backup frames to a node that did not announce them is
// told nothing, as it is told nothing about any other frame it should not
// have sent. Until it also announces share restore, a try abort and a
// restore frame are dropped the same way. An inventory request belongs to
// share backups and is taken whether or not share restore is announced.
type BackupPlane struct {
	announced bool
	restore   bool
	rounds    BackupRounds
	keys      RecoveryKeys
	transfers Transfers
	restores  Restores
	now       func() time.Time
	// requests and bundles are the process's windows of restore requests
	// and restore bundles handed to the transfers, and inventories its
	// window of inventory requests handed to the rounds.
	requests    *frameWindow
	bundles     *frameWindow
	inventories *frameWindow
}

// NewBackupPlane composes the backup plane.
func NewBackupPlane(p BackupPlaneParams) *BackupPlane {
	now := p.Now
	if now == nil {
		now = time.Now
	}

	return &BackupPlane{
		announced: p.Announced, restore: bool(p.Restore), rounds: p.Rounds, keys: p.Keys, transfers: p.Transfers,
		restores: p.Restores, now: now,
		requests:    newFrameWindow(restoreFrameBudget, restoreFrameInterval),
		bundles:     newFrameWindow(restoreFrameBudget, restoreFrameInterval),
		inventories: newFrameWindow(inventoryRequestBudget, backup.InventoryInterval),
	}
}

// Attach starts the backup session of one session: the set of vaults whose
// recovery key it announced starts empty, so the first key pass announces
// every key the node holds. The link's waiting path carries the
// announcements; it is the session's backup strand that waits on it.
func (p *BackupPlane) Attach(link Link) BackupSession {
	return &backupSession{plane: p, link: link, announced: make(map[ids.VaultID]uint64)}
}

// backupSession is one session's backup plane. Only the session's backup
// strand calls it, one call at a time, so its memory needs no lock.
type backupSession struct {
	plane *BackupPlane
	link  Link
	// announced is the issue of the key announced in this session, by vault.
	// It holds one entry per vault the node holds a key for, no more.
	announced map[ids.VaultID]uint64
}

// Handle hands frame to the stage of its class. An answer of a round start
// is the node's copy, sent as a share backup; an answer of a round's copies
// is its attestation. A result and a try abort are never answered, and a
// refused round frame gets no answer either (roundFrame). A restore frame is
// answered as its outcome says (restoreAnswer), refused or not, and an
// inventory request with its list or with nothing (inventory).
func (s *backupSession) Handle(
	ctx context.Context, frame pairing.BackupFrame,
) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
	var none pairing.FrameVerdict

	if !s.plane.announced {
		return nil, none, nil
	}

	switch frame.Class {
	case pairing.BackupClassRestoreRequest, pairing.BackupClassRestoreBundle:
		return s.restoreFrame(ctx, frame)
	case pairing.BackupClassInventoryRequest:
		return s.inventory(ctx, frame)
	case pairing.BackupClassRoundStart, pairing.BackupClassShareBackups, pairing.BackupClassRoundResult,
		pairing.BackupClassTryAbort:
		return s.roundFrame(ctx, frame)
	default:
		return nil, none, werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a frame of no class")
	}
}

// KeyPass issues the keys that are due, at most backup.KeyPassBatch vaults
// per pass, and announces each issued key at once; then it announces the
// newest key of every vault this session has not announced yet. A key the
// link did not take is not taken as announced, so the next pass sends it
// again. A failure to issue or to read does not stop the rest of the pass:
// KeyPass announces what it has and returns the failures joined.
func (s *backupSession) KeyPass(ctx context.Context) error {
	if !s.plane.announced {
		return nil
	}

	issued, issueErr := s.plane.keys.IssueDue(ctx, backup.KeyPassBatch)
	for _, key := range issued {
		s.announce(ctx, key)
	}

	newest, newestErr := s.plane.keys.Newest(ctx)
	for _, key := range newest {
		issue, sent := s.announced[key.VaultID]
		if sent && issue == key.Issue {
			continue
		}

		s.announce(ctx, key)
	}

	err := errors.Join(issueErr, newestErr)
	if err != nil {
		return werr.Wrapf(err, "running a recovery key pass")
	}

	return nil
}

// roundFrame runs a round frame or a try abort at its stage and answers the
// stage's artifact, if any, as the frame its class answers with.
func (s *backupSession) roundFrame(
	ctx context.Context, frame pairing.BackupFrame,
) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
	var none pairing.FrameVerdict

	outcome, kind, err := s.stage(ctx, frame)
	if err != nil {
		return nil, none, err
	}

	verdict := pairing.FrameVerdict{Refused: outcome.Refused, Reason: ""}
	if outcome.Refused {
		verdict.Reason = outcome.Reason.String()
	}

	if outcome.Refused || outcome.Answer == nil {
		return nil, verdict, nil
	}

	if kind == pairing.SignerFrameUnknown {
		return nil, none, werr.Wrapf(errorz.BackendFailure, "a round result has no answer to send")
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	answer := &pairing.SignerFrame{
		Kind: kind,
		Artifact: &pairing.SignedArtifact{
			Canonical: outcome.Answer.Canonical, IdentitySignature: outcome.Answer.IdentitySignature,
		},
	}

	return answer, verdict, nil
}

// stage runs the stage of frame's class and names the frame its answer
// travels as: unknown for a result and a try abort, which answer nothing.
func (s *backupSession) stage(
	ctx context.Context, frame pairing.BackupFrame,
) (backup.Outcome, pairing.SignerFrameKind, error) {
	var (
		outcome backup.Outcome
		kind    pairing.SignerFrameKind
		err     error
	)

	switch frame.Class {
	case pairing.BackupClassRoundStart:
		outcome, err = s.plane.rounds.Start(ctx, frame)
		kind = pairing.SignerFrameShareBackup
	case pairing.BackupClassShareBackups:
		outcome, err = s.plane.rounds.Verify(ctx, frame)
		kind = pairing.SignerFrameBackupAttestation
	case pairing.BackupClassRoundResult:
		outcome, err = s.plane.rounds.Confirm(ctx, frame)
		kind = pairing.SignerFrameUnknown
	case pairing.BackupClassTryAbort:
		err = s.abortTry(ctx, frame)
		kind = pairing.SignerFrameUnknown
	case pairing.BackupClassRestoreRequest, pairing.BackupClassRestoreBundle, pairing.BackupClassInventoryRequest:
		return outcome, kind, werr.Wrapf(errorz.BackendFailure, "a %s was handed to a round stage", frame.Class)
	default:
		return outcome, kind, werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a frame of no class")
	}

	if err != nil {
		return outcome, kind, werr.Wrapf(err, "handling a backup %s", frame.Class)
	}

	return outcome, kind, nil
}

// abortTry hands the hub's abort to the transfers, which drop the try it
// names, if any, while the build announces share restore; otherwise it is
// dropped without a word.
func (s *backupSession) abortTry(ctx context.Context, frame pairing.BackupFrame) error {
	if !s.plane.restore {
		return nil
	}

	if frame.Abort == nil {
		return werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a try abort without its abort")
	}

	err := s.plane.transfers.Abort(ctx, *frame.Abort)
	if err != nil {
		return werr.Wrapf(err, "aborting the transfer try")
	}

	return nil
}

// restoreFrame hands a restore frame to the transfers while the build
// announces share restore, and drops it without a word otherwise: a request
// to Issue, with the session's directory, and a bundle to Restore, each
// within the process's budget of its kind. A frame past its budget is
// dropped unanswered, with a verdict the strand logs.
func (s *backupSession) restoreFrame(
	ctx context.Context, frame pairing.BackupFrame,
) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
	var none pairing.FrameVerdict

	if !s.plane.restore {
		return nil, none, nil
	}

	var (
		outcome transfer.Outcome
		about   pairing.ControlCorrelation
		err     error
	)

	if spent := s.plane.spent(frame.Class); spent != "" {
		return nil, pairing.FrameVerdict{Refused: true, Reason: spent.String()}, nil
	}

	switch {
	case frame.Class == pairing.BackupClassRestoreRequest && frame.Request != nil:
		about = attemptCorrelation(frame.Request.AccountID, frame.Request.AttemptID)
		outcome, err = s.plane.restores.Issue(ctx, *frame.Request, s.link.Directory)
	case frame.Class == pairing.BackupClassRestoreBundle && frame.Bundle != nil:
		about = attemptCorrelation(frame.Bundle.AccountID, frame.Bundle.AttemptID)
		outcome, err = s.plane.restores.Restore(ctx, *frame.Bundle)
	default:
		return nil, none, werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a %s without its frame",
			frame.Class)
	}

	if err != nil {
		// Only a refusal stands beside the node's own failure: a part or an
		// attestation beside one is not sent, and the frame is handled again
		// when the hub sends it again.
		var answer *pairing.SignerFrame

		verdict := none
		if outcome.Refusal != nil {
			answer, verdict = restoreAnswer(outcome, about)
		}

		return answer, verdict, werr.Wrapf(err, "handling a backup %s", frame.Class)
	}

	answer, verdict := restoreAnswer(outcome, about)

	return answer, verdict, nil
}

// spent counts a restore frame or an inventory request of class against the
// process's budget of its kind, and names why it is dropped when the budget
// is spent.
//
//nolint:exhaustive // only the two restore classes and the inventory request reach this.
func (p *BackupPlane) spent(class pairing.BackupClass) transfer.Reason {
	switch class {
	case pairing.BackupClassRestoreRequest:
		if !p.requests.take(p.now()) {
			return transfer.ReasonRequestTooSoon
		}
	case pairing.BackupClassRestoreBundle:
		if !p.bundles.take(p.now()) {
			return transfer.ReasonBundleTooSoon
		}
	case pairing.BackupClassInventoryRequest:
		if !p.inventories.take(p.now()) {
			return transfer.ReasonInventoryTooSoon
		}
	default:
	}

	return ""
}

// inventory hands an inventory request to the rounds within the process's
// budget of inventory requests, and answers the list as the backup
// inventory, sent as the rounds read it. A request past the budget, and one
// the rounds list nothing for, is answered with nothing and its reason is
// the verdict the strand logs: the hub repeats a request it still needs. The
// node's own failure answers nothing either; the request is handled again
// when the hub sends it again. A request is checked to name its vault and
// account before it spends the budget.
func (s *backupSession) inventory(
	ctx context.Context, frame pairing.BackupFrame,
) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
	var none pairing.FrameVerdict

	if frame.VaultID.IsZero() || frame.AccountID.IsZero() {
		return nil, none, werr.Wrapf(errorz.BackendFailure,
			"the backup plane was handed an inventory request naming no vault or account")
	}

	if spent := s.plane.spent(frame.Class); spent != "" {
		return nil, pairing.FrameVerdict{Refused: true, Reason: spent.String()}, nil
	}

	list, reason, err := s.plane.rounds.Inventory(ctx, frame.VaultID, frame.AccountID)
	if err != nil {
		return nil, none, werr.Wrapf(err, "handling a backup %s", frame.Class)
	}

	if list == nil {
		if !reason.IsValid() {
			return nil, none, werr.Wrapf(
				errorz.BackendFailure,
				"the rounds answered an inventory with neither a list nor a reason",
			)
		}

		return nil, pairing.FrameVerdict{Refused: true, Reason: reason.String()}, nil
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{Kind: pairing.SignerFrameBackupInventory, Inventory: list}, none, nil
}

// attemptCorrelation names the account and the attempt a restore frame's
// error frame is about, and nothing else.
func attemptCorrelation(accountID ids.AccountID, attemptID ids.AttemptID) pairing.ControlCorrelation {
	return pairing.ControlCorrelation{
		ResourceID: nil, AccountID: accountID, AccountManifestHash: nil, KeyEpoch: nil, AttemptID: attemptID,
	}
}

// restoreAnswer is the frame a restore outcome is answered with and the
// verdict the strand logs: the error frame naming the account and the
// attempt (about) for a refusal -- ATTEMPT_EXPIRED for an elapsed window or
// deadline, STALE_ATTEMPT otherwise -- in the node's own words for its
// reason; the part, with the copy it was made from beside it when the
// outcome carries it; the attestation; or no frame for an outcome with
// nothing set.
func restoreAnswer(
	outcome transfer.Outcome, about pairing.ControlCorrelation,
) (*pairing.SignerFrame, pairing.FrameVerdict) {
	var none pairing.FrameVerdict

	switch {
	case outcome.Refusal != nil:
		return transferRefusalAbout(*outcome.Refusal, about),
			pairing.FrameVerdict{Refused: true, Reason: outcome.Refusal.Reason.String()}
	case outcome.Part != nil:
		//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
		answer := &pairing.SignerFrame{
			Kind: pairing.SignerFrameShareRestorePart, Artifact: signedArtifact(*outcome.Part),
		}
		if outcome.Backup != nil {
			answer.Attached = signedArtifact(*outcome.Backup)
		}

		return answer, none
	case outcome.Attestation != nil:
		//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
		return &pairing.SignerFrame{
			Kind: pairing.SignerFrameShareRestoreAttestation, Artifact: signedArtifact(*outcome.Attestation),
		}, none
	default:
		return nil, none
	}
}

func signedArtifact(signed transfer.Signed) *pairing.SignedArtifact {
	return &pairing.SignedArtifact{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// announce sends one key's announcement through the link's waiting path and
// remembers it as announced only when the writer took it.
func (s *backupSession) announce(ctx context.Context, key backup.OwnKey) {
	if ctx.Err() != nil {
		return
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	frame := pairing.SignerFrame{
		Kind: pairing.SignerFrameRecoveryKeyAnnouncement,
		Artifact: &pairing.SignedArtifact{
			Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
		},
	}

	if s.send(ctx, frame) {
		s.announced[key.VaultID] = key.Issue
	}
}

// send hands one frame to the session's writer: through the waiting path
// when the session offers one, and otherwise through the path that never
// waits.
func (s *backupSession) send(ctx context.Context, frame pairing.SignerFrame) bool {
	if s.link.Await != nil {
		return s.link.Await(ctx, frame)
	}

	return s.link.Send != nil && s.link.Send(frame)
}
