package announcementresponder

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The bounds one process holds the self-tests of changes to.
//
// changeSelfTestConcurrency is how many run at once. It bounds a hub that
// asks for more than the minimal quorums of one account one after another,
// and keeps the other control strands for signing and key generation.
//
// changeSelfTestBudget is how many requests reach the admission within
// changeSelfTestInterval: it bounds the sessions a hub can start and the
// locked units it can make the node run.
//
// selfTestDropLogBudget is how many frames of one kind the hub can send as
// often as it likes -- a self-test request left unanswered, an activation
// request whose challenge does not decode, an intent the decode gate refuses
// -- one process describes in full; past it, every selfTestDropLogInterval-th
// is.
const (
	changeSelfTestConcurrency = 1
	changeSelfTestBudget      = 64
	changeSelfTestInterval    = 30 * time.Second
	selfTestDropLogBudget     = 8
	selfTestDropLogInterval   = 1024
)

// selfTestGate holds the self-tests of changes this process runs, at most
// changeSelfTestConcurrency of them.
type selfTestGate chan struct{}

func newSelfTestGate() selfTestGate { return make(selfTestGate, changeSelfTestConcurrency) }

// enter takes a place in the gate, reporting false when every place is
// taken. It never waits: a busy gate is a request left for the hub's repeat.
func (g selfTestGate) enter() bool {
	select {
	case g <- struct{}{}:
		return true
	default:
		return false
	}
}

// leave gives back the place enter took.
func (g selfTestGate) leave() { <-g }

// frameWindow counts the frames of one kind taken within the last interval,
// at most budget of them. Sessions of the process take from it concurrently.
type frameWindow struct {
	mu       sync.Mutex
	budget   int
	interval time.Duration
	taken    []time.Time
}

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

// selfTestDrops counts, for the budget of their log lines, four kinds of
// frames left unanswered, each under a count of its own: the self-test
// requests of changes, the activation requests whose challenge does not
// decode, the vault invitations and account certificates whose artifact does
// not decode, and the intents the decode gate refuses. A flood of one kind
// cannot spend the lines of another.
type selfTestDrops struct {
	dropped     atomic.Int64
	undecodable atomic.Int64
	artifacts   atomic.Int64
	intents     atomic.Int64
}

// The reasons a self-test request of a change is left unanswered, as its
// drop line names them.
const (
	dropSelfTestBusy    = "self_test_busy"
	dropSelfTestTooSoon = "self_test_too_soon"
	dropSelfTestLive    = "self_test_live"
)

// drop logs a self-test request of a change left unanswered within the
// budget, naming the reason and nothing the frame carried: a hub can send
// such requests as often as it likes.
func (d *selfTestDrops) drop(reason string) {
	count, speak := within(&d.dropped)
	if !speak {
		return
	}

	log.Info().Str("reason", reason).Int64("seen_so_far", count).
		Msg("a self-test request of a change of access was left unanswered")
}

// undecodableChallenge logs, within the budget, an activation request whose
// challenge does not decode. Such a request names neither its account nor its
// key epoch, and a hub can send it as often as it likes. It is a warning: an
// honest hub never sends one, so an operator should see that the hub does.
func (d *selfTestDrops) undecodableChallenge() {
	count, speak := within(&d.undecodable)
	if !speak {
		return
	}

	log.Warn().Str("reason", "challenge_invalid").Int64("seen_so_far", count).
		Msg("an activation request whose challenge does not decode was left unanswered")
}

// undecodableArtifact logs, within the budget, a vault invitation or an
// account certificate whose artifact does not decode. Such a frame carries
// nothing outside its artifact, so it names no subject to answer under, and a
// hub can send it as often as it likes. The line names neither the frame's
// bytes nor what the decoder said about them.
func (d *selfTestDrops) undecodableArtifact() {
	count, speak := within(&d.artifacts)
	if !speak {
		return
	}

	log.Warn().Str("reason", "artifact_invalid").Int64("seen_so_far", count).
		Msg("a vault invitation or account certificate whose artifact does not decode was left unanswered")
}

// within counts one request on seen, reporting the running total and
// whether the budget lets its line be written: the first
// selfTestDropLogBudget, then every selfTestDropLogInterval-th.
func within(seen *atomic.Int64) (int64, bool) {
	count := seen.Add(1)

	return count, count <= selfTestDropLogBudget || count%selfTestDropLogInterval == 0
}

// changeSelfTest answers the hub's request for the self-test of a change's
// new shares by one minimal quorum, in one order:
//
//   - the request is judged on the node's records, with nothing locked or
//     written (Transfers.JudgeSelfTest): a refusal is answered with its
//     verdict, a repeat from the self-test stored under its attempt, and a
//     live self-test of the account at the same key epoch keeps it silent
//     while this process runs that one or its deadline has not passed; one
//     this process does not run and whose deadline passed is ended
//     deadline_passed, and the request goes on;
//   - the request then takes a place in the gate, which runs one self-test of
//     a change at a time, and a unit of the process's budget; a busy gate or
//     a spent budget answers nothing;
//   - the admission judges it again under the locks, takes one self-test
//     from the account's count and stores it (Transfers.AdmitSelfTest), and
//     the self-test runs (runSelfTest) under the gate, which it leaves once
//     its result is stored.
//
// A failure of the judgement or the admission is the node's own: the request
// stays due for the hub's repeat, and nothing is answered.
func (w *Worker) changeSelfTest(
	ctx context.Context, challenge *artifacts.ActivationChallenge, control announcement,
) (*pairing.SignerFrame, error) {
	request := transfer.SelfTestRequest{
		AttemptID: control.AttemptID, Challenge: control.Canonical,
		Quorum: control.QuorumSignerIDs, DeadlineUnixMs: control.DeadlineUnixMs,
	}

	judged, err := w.transfers.JudgeSelfTest(ctx, request)
	if err != nil {
		return nil, werr.Wrapf(err, "judging the self-test of a change")
	}

	answered, goOn, err := w.selfTestJudged(ctx, judged, control)
	if err != nil || !goOn {
		return answered, err
	}

	if !w.selfTestGate.enter() {
		w.selfTestDrops.drop(dropSelfTestBusy)

		return nil, nil //nolint:nilnil // the hub repeats the request.
	}

	defer w.selfTestGate.leave()

	if !w.selfTestWindow.take(w.now()) {
		w.selfTestDrops.drop(dropSelfTestTooSoon)

		return nil, nil //nolint:nilnil // the hub repeats the request.
	}

	admitted, err := w.transfers.AdmitSelfTest(ctx, request)
	if err != nil {
		return nil, werr.Wrapf(err, "admitting the self-test of a change")
	}

	if admitted.Attempt == nil {
		answered, _, err = w.selfTestJudged(ctx, admitted, control)

		return answered, err
	}

	if admitted.Under == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "an admitted self-test came back without what it runs under")
	}

	return w.runSelfTest(ctx, admitted.Attempt, ActivationRequest{
		Attempt: admitted.Attempt, Challenge: challenge, Quorum: admitted.Quorum,
		Under: &mpc.SelfTestUnder{
			Run: admitted.Under.Run, Manifest: admitted.Under.Manifest, Version: admitted.Under.Version,
		},
	}, "", control)
}

// selfTestJudged answers what a judgement of a self-test of a change came to
// and reports whether the request goes on: a refusal with its verdict
// (refuseSelfTest), a repeat from its stored self-test (repeatRun), and a
// live self-test of the account at the same key epoch with silence, unless
// this process does not run it and its deadline passed: it is ended
// deadline_passed and the request goes on. A judgement that admitted the
// request goes on.
func (w *Worker) selfTestJudged(
	ctx context.Context, judged transfer.SelfTestAdmitted, control announcement,
) (*pairing.SignerFrame, bool, error) {
	switch {
	case judged.Refused != "":
		answered, err := refuseSelfTest(judged.Refused, "this self-test of a change is not admitted", control)

		return answered, false, err
	case judged.Repeat != nil:
		answered, err := w.repeatRun(ctx, judged.Repeat, pairing.ResponseActivationAttestation, control)

		return answered, false, err
	case judged.Live != nil:
		return w.liveSelfTest(ctx, judged.Live)
	default:
		return nil, true, nil
	}
}

// liveSelfTest settles a self-test that stands in the request's way: silence
// while this process runs it or its stored deadline has not passed, and
// otherwise it is ended deadline_passed, with nothing answered about it, and
// the request goes on.
func (w *Worker) liveSelfTest(ctx context.Context, live *account.Attempt) (*pairing.SignerFrame, bool, error) {
	if w.relay.Registered(live.AttemptID) {
		w.selfTestDrops.drop(dropSelfTestLive)

		return nil, false, nil
	}

	over, err := expired(live, 0, time.Time{}, w.now())
	if err != nil {
		return nil, false, err
	}

	if !over {
		w.selfTestDrops.drop(dropSelfTestLive)

		return nil, false, nil
	}

	_, err = w.failNative(ctx, attemptRow{attemptID: live.AttemptID, kind: live.Kind},
		account.AttemptStateExpired, account.AttemptFailureDeadlinePassed)
	if err != nil {
		return nil, false, werr.Wrapf(err, "ending the overdue self-test")
	}

	return nil, true, nil
}
