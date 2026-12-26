package announcementresponder_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// selftest_test.go pins the worker's side of the self-test of a transfer
// try: the fork of an activation request above key epoch zero, the bounds
// the process holds those self-tests to (one at a time, a budget per
// interval, a bounded drop log), the run built from the stored row, and the
// routing of its abort, lease and terminal states to the self-tests.

// The process's bounds, as selftest.go states them.
const (
	trySelfTestBudget   = 64
	trySelfTestInterval = 30 * time.Second
	dropLogBudget       = 8
)

// errAccountPathTaken fails any read of the account's own rows, so a test
// whose self-test of a try reached them fails by name.
var errAccountPathTaken = errors.New("the account's own rows were read")

// tryChallenge is the fixture's challenge naming the state of a try at key
// epoch one.
func (f *fixture) tryChallenge(attemptID ids.AttemptID) *artifacts.ActivationChallenge {
	challenge := f.challenge(attemptID)
	challenge.KeyEpoch = 1

	return challenge
}

// tryControl is the hub's request of the self-test of the try for the
// fixture's quorum, in the order given.
func (f *fixture) tryControl(attemptID ids.AttemptID, quorum ...ids.SignerID) pairing.Control {
	control := f.activationControlFor(f.tryChallenge(attemptID), attemptID)
	if len(quorum) > 0 {
		control.QuorumSignerIDs = quorum
	}

	return control
}

// tryRow is the self-test stored under attemptID for challenge, in state.
func (f *fixture) tryRow(
	attemptID ids.AttemptID, challenge *artifacts.ActivationChallenge, state account.AttemptState,
) *account.Attempt {
	row := f.attemptRow(attemptID, account.AttemptKindActivation, state)
	row.KeyEpoch = 1
	row.RequestBytes = challenge.Canonical()
	row.RequestHash = challenge.Hash()

	return row
}

// withEpoch replaces the key epoch the refusal is expected to name.
func (w wireCorrelation) withEpoch(keyEpoch uint64) wireCorrelation {
	w.keyEpoch = &keyEpoch

	return w
}

// tryParent is the cap the stored self-tests of these tests hold.
func tryParent() time.Time { return testNow().Add(10 * time.Minute) }

// sortedQuorum is quorum in id order, as the self-tests store it.
func sortedQuorum(quorum []ids.SignerID) []ids.SignerID {
	return slices.SortedFunc(slices.Values(quorum), ids.SignerID.Compare)
}

// adopted is the admission of row, storing quorum.
func adopted(row *account.Attempt, quorum []ids.SignerID) workersannouncementresponder.TrySelfTestAdmission {
	return workersannouncementresponder.TrySelfTestAdmission{
		Attempt: row, ParentExpiresAt: tryParent(), Quorum: sortedQuorum(quorum), Refusal: nil, Silent: "",
	}
}

func refusedWith(reason transfer.Reason) workersannouncementresponder.TrySelfTestAdmission {
	return workersannouncementresponder.TrySelfTestAdmission{
		Attempt: nil, ParentExpiresAt: time.Time{}, Quorum: nil,
		Refusal: &transfer.Refusal{Expired: reason == transfer.ReasonExpired, Reason: reason}, Silent: "",
	}
}

func silentWith(reason transfer.Reason) workersannouncementresponder.TrySelfTestAdmission {
	return workersannouncementresponder.TrySelfTestAdmission{
		Attempt: nil, ParentExpiresAt: time.Time{}, Quorum: nil, Refusal: nil, Silent: reason,
	}
}

// trySelfTestResult is what a fake run of a self-test produces.
func trySelfTestResult() workersannouncementresponder.ActivationResult {
	return workersannouncementresponder.ActivationResult{
		Attestation:     artifact.Signed{Canonical: []byte("try attestation"), IdentitySignature: []byte("sig")},
		QuorumSignature: []byte("quorum sig"),
	}
}

// succeededRow is row as its success stores it, with result's answer.
func succeededRow(row *account.Attempt, result workersannouncementresponder.ActivationResult) *account.Attempt {
	done := *row
	done.State = account.AttemptStateSucceeded
	done.ResponseBytes = artifact.Response{
		Canonical: result.Attestation.Canonical, IdentitySignature: result.Attestation.IdentitySignature,
		QuorumSignature: result.QuorumSignature,
	}.Encode()

	return &done
}

// noneStored arms every read of the self-test under an attempt to find none.
func (h *harness) noneStored() {
	h.trySelfTests.EXPECT().Attempt(mock.Anything, mock.Anything).
		Return(nil, time.Time{}, false, nil).Maybe()
}

// runsTo arms every self-test admitted as row to run to its success: Begin,
// the run and Succeed, each reporting what it was handed.
func (h *harness) runsTo(row *account.Attempt) <-chan workersannouncementresponder.ActivationRequest {
	requests := make(chan workersannouncementresponder.ActivationRequest, 128)
	result := trySelfTestResult()

	h.trySelfTests.EXPECT().Begin(mock.Anything, row.AttemptID).Return(nil).Maybe()
	h.execution.EXPECT().RunTrySelfTest(mock.Anything, mock.Anything).
		Run(func(_ context.Context, request workersannouncementresponder.ActivationRequest) { requests <- request }).
		Return(result, noopRelease, nil).Maybe()
	h.trySelfTests.EXPECT().Succeed(mock.Anything, row.AttemptID, mock.Anything).
		Return(succeededRow(row, result), nil).Maybe()

	return requests
}

// admissions counts the requests that reached the admission.
type admissions struct {
	mu    sync.Mutex
	asked []workersannouncementresponder.TrySelfTestRequest
}

func (a *admissions) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return len(a.asked)
}

// admitAs arms every admission to answer what answer gives for the request,
// counting each.
func (h *harness) admitAs(
	answer func(workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission,
) *admissions {
	counted := &admissions{mu: sync.Mutex{}, asked: nil}

	h.trySelfTests.EXPECT().Admit(mock.Anything, mock.Anything).
		RunAndReturn(func(
			_ context.Context, req workersannouncementresponder.TrySelfTestRequest,
		) (workersannouncementresponder.TrySelfTestAdmission, error) {
			counted.mu.Lock()
			counted.asked = append(counted.asked, req)
			counted.mu.Unlock()

			return answer(req), nil
		}).Maybe()

	return counted
}

// clock is a test's movable clock.
type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.at
}

func (c *clock) move(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.at = c.at.Add(by)
}

// newClockedRestoreHarness is newRestoreHarness on a clock the test moves.
func newClockedRestoreHarness(t *testing.T) (*harness, *clock) {
	t.Helper()

	moving := &clock{mu: sync.Mutex{}, at: testNow()}
	h := newHarness(t)
	h.now = moving.now
	h.worker = newWorker(h.dependencies(true))

	return h, moving
}

// captureLog routes the process log to a buffer for the test's length.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()

	logs := &lockedBuffer{mu: sync.Mutex{}, buf: bytes.Buffer{}}
	previous := log.Logger
	log.Logger = zerolog.New(logs)

	t.Cleanup(func() { log.Logger = previous })

	return logs
}

// lockedBuffer is a log sink the worker's goroutines write to safely.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

// dropLines are the lines of requests left unanswered.
func (b *lockedBuffer) dropLines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()

	var lines []string

	for line := range strings.SplitSeq(strings.TrimSpace(b.buf.String()), "\n") {
		if strings.Contains(line, "a self-test request of a transfer try was left unanswered") {
			lines = append(lines, line)
		}
	}

	return lines
}

// ── the fork ────────────────────────────────────────────────────────────

// A request above key epoch zero goes to the self-test of a try, which
// admits, runs and stores it, and is answered with the stored attestation:
// no ceremony attempt, account or account epoch is read or written (the
// ceremonies are a strict mock armed with nothing, and any account read
// fails the reaction).
func TestAnActivationAboveKeyEpochZeroGoesToTheTrySelfTest(t *testing.T) {
	t.Parallel()

	h := newRestoreHarness(t)
	sample := newFixture(t)
	h.accounts.getErr = errAccountPathTaken

	attempt := attemptID(t)
	control := sample.tryControl(attempt)
	row := sample.tryRow(attempt, sample.tryChallenge(attempt), account.AttemptStatePending)

	h.noneStored()
	asked := h.admitAs(
		func(workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
			return adopted(row, control.QuorumSignerIDs)
		},
	)
	runs := h.runsTo(row)

	response := requireResponse(t, h.announce(t, control), pairing.ResponseActivationAttestation)
	require.Equal(t, []byte("try attestation"), response.Artifact.Canonical)
	require.Equal(t, []byte("quorum sig"), response.QuorumSignature)

	require.Equal(t, 1, asked.count())
	require.Equal(t, workersannouncementresponder.TrySelfTestRequest{
		AttemptID: attempt, Challenge: control.Canonical, Quorum: control.QuorumSignerIDs,
		DeadlineUnixMs: control.DeadlineUnixMs,
	}, asked.asked[0], "the admission was not handed the frame as it came")

	run := waittest.Within(t, runs, recordWait, "the self-test never ran")
	require.Equal(t, row, run.Attempt)
}

// A request at key epoch zero keeps the account's own path, and so does one
// above it on a build without share restore, which that path refuses:
// neither reaches the self-tests of tries (a strict mock armed with
// nothing).
func TestAnActivationAtKeyEpochZeroKeepsTheAccountPath(t *testing.T) {
	t.Parallel()

	restoring := newRestoreHarness(t)
	sample := newFixture(t)
	restoring.accounts.value = nil

	requireRefusal(t, restoring.announce(t, sample.activationControl(attemptID(t))), pairing.ErrorStaleAttempt)

	plain := newHarness(t)
	plain.accounts.value = sample.accountRow(account.StateProvisioning)

	refusal := requireRefusal(t, plain.announce(t, sample.tryControl(attemptID(t))), pairing.ErrorStaleAttempt)
	require.Contains(t, refusal.Message, "did not admit", "the account path did not judge the epoch")
}

// The account's own self-test accepts a request without a deadline as it
// always did, on a build with share restore too: it is adopted under the
// account manifest's window.
func TestTheAccountSelfTestAcceptsARequestWithoutADeadlineAsBefore(t *testing.T) {
	t.Parallel()

	h := newRestoreHarness(t)
	sample := newFixture(t)
	h.accounts.value = sample.accountRow(account.StateProvisioning)
	h.epochOf(t, sample.epochRow())

	control := sample.activationControl(attemptID(t))
	control.DeadlineUnixMs = 0

	captured := adoptCapturing(t, h)
	_, err := h.worker.Announce(t.Context(), control, nil)
	require.Error(t, err, "the stub adoption's error stops the reaction after the capture")

	adoption := waittest.Within(t, captured, recordWait, "the request was never adopted")
	require.Equal(t, time.UnixMilli(sample.accountM.ExpiresAtUnixMs).UTC(), adoption.ExpiresAt)
}

// A request of a try's self-test without a deadline is refused before the
// self-tests are read and takes no budget: a full budget of such requests
// leaves the next request with a deadline to reach the admission.
func TestATrySelfTestWithoutADeadlineIsRefused(t *testing.T) {
	t.Parallel()

	h := newRestoreHarness(t)
	sample := newFixture(t)

	for range trySelfTestBudget + 1 {
		attempt := attemptID(t)
		control := sample.tryControl(attempt)
		control.DeadlineUnixMs = 0

		refusal := requireRefusal(t, h.announce(t, control), pairing.ErrorStaleAttempt)
		requireCorrelation(t, refusal, sample.accountAxes().withEpoch(1).withAttempt(attempt))
	}

	h.trySelfTests.AssertNotCalled(t, "Attempt", mock.Anything, mock.Anything)

	h.noneStored()
	asked := h.admitAs(
		func(workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
			return silentWith(transfer.ReasonTryNotYet)
		},
	)

	require.Nil(t, h.announce(t, sample.tryControl(attemptID(t))))
	require.Equal(t, 1, asked.count(), "the requests without a deadline took the budget")
}

// ── the run ─────────────────────────────────────────────────────────────

// The run is built from the stored row: its challenge and its quorum in id
// order, whose first member receives the signature. Two frames naming the
// same set in different orders lead to the same run.
func TestARunOfATrySelfTestIsBuiltFromItsStoredRow(t *testing.T) {
	t.Parallel()

	h := newRestoreHarness(t)
	sample := newFixture(t)

	attempt := attemptID(t)
	quorum := sortedQuorum([]ids.SignerID{sample.roster[0], sample.roster[1]})
	row := sample.tryRow(attempt, sample.tryChallenge(attempt), account.AttemptStatePending)

	h.noneStored()
	h.admitAs(func(workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
		return adopted(row, quorum)
	})
	runs := h.runsTo(row)

	requireResponse(t, h.announce(t, sample.tryControl(attempt, quorum[0], quorum[1])),
		pairing.ResponseActivationAttestation)
	requireResponse(t, h.announce(t, sample.tryControl(attempt, quorum[1], quorum[0])),
		pairing.ResponseActivationAttestation)

	first := waittest.Within(t, runs, recordWait, "the first frame never ran")
	second := waittest.Within(t, runs, recordWait, "the second frame never ran")

	require.Equal(t, first, second, "the order of a frame's quorum changed the run")
	require.Equal(t, quorum, first.Quorum, "the run's quorum is not the stored one in id order")
	require.Equal(t, row.RequestBytes, first.Challenge.Canonical(), "the run's challenge is not the stored one")
}

// A refusal of the admission is the error frame its reason names, with the
// challenge's correlation: quorum_invalid is a stale attempt, and expired
// an expired one.
func TestARefusedTrySelfTestIsAnErrorFrame(t *testing.T) {
	t.Parallel()

	for _, refused := range []struct {
		reason transfer.Reason
		code   pairing.ErrorCode
	}{
		{reason: transfer.ReasonQuorumInvalid, code: pairing.ErrorStaleAttempt},
		{reason: transfer.ReasonExpired, code: pairing.ErrorAttemptExpired},
	} {
		reason, code := refused.reason, refused.code
		h := newRestoreHarness(t)
		sample := newFixture(t)
		attempt := attemptID(t)

		h.noneStored()
		h.admitAs(
			func(workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
				return refusedWith(reason)
			},
		)

		refusal := requireRefusal(t, h.announce(t, sample.tryControl(attempt)), code)
		requireCorrelation(t, refusal, sample.accountAxes().withEpoch(1).withAttempt(attempt))
	}
}

// A failure of the admission is the node's own: the request is left due,
// with no frame, and the gate is free for the next request.
func TestAFailedTrySelfTestAdmissionAnswersNothing(t *testing.T) {
	t.Parallel()

	h := newRestoreHarness(t)
	sample := newFixture(t)

	h.noneStored()
	h.trySelfTests.EXPECT().Admit(mock.Anything, mock.Anything).
		Return(workersannouncementresponder.TrySelfTestAdmission{}, errStorage).Once()

	frame, err := h.worker.Announce(t.Context(), sample.tryControl(attemptID(t)), nil)
	require.ErrorIs(t, err, errStorage)
	require.Nil(t, frame, "the node's own failure was answered to the hub")

	asked := h.admitAs(
		func(workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
			return silentWith(transfer.ReasonTryNotYet)
		},
	)
	require.Nil(t, h.announce(t, sample.tryControl(attemptID(t))))
	require.Equal(t, 1, asked.count(), "the failed admission kept the gate")
}

// A repeat of a self-test that ended is answered from its row; one this
// process runs is left unanswered; neither reaches the admission.
func TestARepeatOfAStoredTrySelfTestIsAnsweredFromItsRow(t *testing.T) {
	t.Parallel()

	h := newRestoreHarness(t)
	sample := newFixture(t)

	attempt := attemptID(t)
	challenge := sample.tryChallenge(attempt)
	lost := sample.tryRow(attempt, challenge, account.AttemptStateNativeStateLost)
	h.trySelfTests.EXPECT().Attempt(mock.Anything, attempt).Return(lost, tryParent(), true, nil).Once()

	requireRefusal(t, h.announce(t, sample.tryControl(attempt)), pairing.ErrorNativeStateLost)

	live := attemptID(t)
	running := sample.tryRow(live, sample.tryChallenge(live), account.AttemptStateRunning)
	h.trySelfTests.EXPECT().Attempt(mock.Anything, live).Return(running, tryParent(), true, nil).Once()
	openTryAttempt(t, h, tryBinding(live, testNow().Add(time.Minute)))

	require.Nil(t, h.announce(t, sample.tryControl(live)), "a run this process holds was answered")

	h.trySelfTests.AssertNotCalled(t, "Admit", mock.Anything, mock.Anything)
}

// A self-test whose try went before its result was stored answers nothing:
// the result is dropped, one line says so, and the gate is free again.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestARunOfADeletedTryIsDropped(t *testing.T) {
	logs := captureLog(t)

	h := newRestoreHarness(t)
	sample := newFixture(t)

	attempt := attemptID(t)
	row := sample.tryRow(attempt, sample.tryChallenge(attempt), account.AttemptStatePending)

	h.noneStored()
	asked := h.admitAs(
		func(req workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
			if req.AttemptID == attempt {
				return adopted(row, []ids.SignerID{sample.roster[0], sample.roster[1]})
			}

			return silentWith(transfer.ReasonTryNotYet)
		},
	)
	h.trySelfTests.EXPECT().Begin(mock.Anything, attempt).Return(nil).Once()
	h.execution.EXPECT().RunTrySelfTest(mock.Anything, mock.Anything).
		Return(trySelfTestResult(), noopRelease, nil).Once()
	h.trySelfTests.EXPECT().Succeed(mock.Anything, attempt, mock.Anything).
		Return(nil, transfer.ErrTryGone).Once()

	require.Nil(t, h.announce(t, sample.tryControl(attempt)), "a run of a deleted try was answered")

	lines := logs.dropLines()
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], string(transfer.ReasonTryGone))

	require.Nil(t, h.announce(t, sample.tryControl(attemptID(t))))
	require.Equal(t, 2, asked.count(), "the dropped run kept the gate")
}

// A self-test whose try went before it began answers nothing: the run never
// starts, one line says so, and the gate is free again.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestARunOfATryGoneBeforeItBeganIsDropped(t *testing.T) {
	logs := captureLog(t)

	h := newRestoreHarness(t)
	sample := newFixture(t)

	attempt := attemptID(t)
	row := sample.tryRow(attempt, sample.tryChallenge(attempt), account.AttemptStatePending)

	h.noneStored()
	asked := h.admitAs(
		func(req workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
			if req.AttemptID == attempt {
				return adopted(row, []ids.SignerID{sample.roster[0], sample.roster[1]})
			}

			return silentWith(transfer.ReasonTryNotYet)
		},
	)
	h.trySelfTests.EXPECT().Begin(mock.Anything, attempt).Return(transfer.ErrTryGone).Once()

	require.Nil(t, h.announce(t, sample.tryControl(attempt)), "a self-test of a deleted try was answered")

	lines := logs.dropLines()
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], string(transfer.ReasonTryGone))

	require.Nil(t, h.announce(t, sample.tryControl(attemptID(t))))
	require.Equal(t, 2, asked.count(), "the dropped self-test kept the gate")
}

// ── the bounds ──────────────────────────────────────────────────────────

// One self-test of a try runs at a time: while one runs, a request of
// another try is left unanswered without reaching the admission, and it is
// admitted once the run ends.
func TestTheGateKeepsOneTrySelfTestRunning(t *testing.T) {
	t.Parallel()

	h := newRestoreHarness(t)
	sample := newFixture(t)

	first, second := attemptID(t), attemptID(t)
	quorum := []ids.SignerID{sample.roster[0], sample.roster[1]}
	firstRow := sample.tryRow(first, sample.tryChallenge(first), account.AttemptStatePending)

	other := sample.tryChallenge(second)
	other.AccountID = uuid.New()
	secondControl := sample.activationControlFor(other, second)
	secondRow := sample.tryRow(second, other, account.AttemptStatePending)
	secondRow.AccountID = ids.AccountID(other.AccountID)

	h.noneStored()
	asked := h.admitAs(
		func(req workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
			if req.AttemptID == first {
				return adopted(firstRow, quorum)
			}

			return adopted(secondRow, quorum)
		},
	)

	running, finish := make(chan struct{}), make(chan struct{})
	result := trySelfTestResult()

	for _, row := range []*account.Attempt{firstRow, secondRow} {
		h.trySelfTests.EXPECT().Begin(mock.Anything, row.AttemptID).Return(nil).Once()
		h.trySelfTests.EXPECT().Succeed(mock.Anything, row.AttemptID, mock.Anything).
			Return(succeededRow(row, result), nil).Once()
	}

	h.execution.EXPECT().RunTrySelfTest(mock.Anything, mock.Anything).
		RunAndReturn(func(
			_ context.Context, request workersannouncementresponder.ActivationRequest,
		) (workersannouncementresponder.ActivationResult, func(), error) {
			if request.Attempt.AttemptID == first {
				close(running)
				<-finish
			}

			return result, noopRelease, nil
		}).Times(2)

	answered := make(chan *pairing.SignerFrame, 1)

	go func() {
		frame, _ := h.worker.Announce(t.Context(), sample.tryControl(first), nil)
		answered <- frame
	}()

	waittest.Within(t, running, recordWait, "the first self-test never ran")

	require.Nil(t, h.announce(t, secondControl), "a second self-test was answered while one ran")
	require.Equal(t, 1, asked.count(), "a request meeting a busy gate reached the admission")

	close(finish)
	requireResponse(t, waittest.Within(t, answered, recordWait, "the first self-test never ended"),
		pairing.ResponseActivationAttestation)

	requireResponse(t, h.announce(t, secondControl), pairing.ResponseActivationAttestation)
	require.Equal(t, 2, asked.count())
}

// The process admits at most a budget of requests per interval, whatever
// the admission answers: refused, silent and adopted requests all take one,
// and the next is left unanswered without reaching the admission; a repeat
// answered from a stored row takes none; once the interval passes, a
// request reaches the admission again.
func TestTheSelfTestBudgetBoundsTheProcess(t *testing.T) {
	t.Parallel()

	h, moving := newClockedRestoreHarness(t)
	sample := newFixture(t)

	stored := attemptID(t)
	ended := sample.tryRow(stored, sample.tryChallenge(stored), account.AttemptStateExpired)
	h.trySelfTests.EXPECT().Attempt(mock.Anything, stored).Return(ended, tryParent(), true, nil).Once()
	h.noneStored()

	adoptedID := attemptID(t)
	row := sample.tryRow(adoptedID, sample.tryChallenge(adoptedID), account.AttemptStatePending)
	h.runsTo(row)

	seen := 0
	asked := h.admitAs(
		func(req workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
			seen++

			switch {
			case req.AttemptID == adoptedID:
				return adopted(row, req.Quorum)
			case seen%2 == 0:
				return refusedWith(transfer.ReasonQuorumInvalid)
			default:
				return silentWith(transfer.ReasonShareNotYet)
			}
		},
	)

	requireResponse(t, h.announce(t, sample.tryControl(adoptedID)), pairing.ResponseActivationAttestation)

	// A repeat answered from its stored row, while the window still has
	// room: if it took a unit, the window would fill one request early.
	requireRefusal(t, h.announce(t, sample.tryControl(stored)), pairing.ErrorAttemptExpired)
	require.Equal(t, 1, asked.count(), "a repeat answered from its row reached the admission")

	for range trySelfTestBudget - 1 {
		h.announce(t, sample.tryControl(attemptID(t)))
	}

	require.Equal(t, trySelfTestBudget, asked.count(), "a repeat answered from its row took a unit of the budget")

	require.Nil(t, h.announce(t, sample.tryControl(attemptID(t))), "a request past the budget was answered")
	require.Equal(t, trySelfTestBudget, asked.count(), "a request past the budget reached the admission")

	moving.move(trySelfTestInterval)

	h.announce(t, sample.tryControl(attemptID(t)))
	require.Equal(t, trySelfTestBudget+1, asked.count(), "the budget never came back")
}

// Requests left unanswered are logged within the budget of the drop log:
// two thousand of them write at most the budget's lines and one more, each
// naming its reason and nothing the frame carried.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestTheDropLogStaysInsideItsBudget(t *testing.T) {
	logs := captureLog(t)

	h := newRestoreHarness(t)
	sample := newFixture(t)

	h.noneStored()
	h.admitAs(func(workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
		return silentWith(transfer.ReasonTryNotYet)
	})

	attempts := make([]ids.AttemptID, 0, 2000)

	for range 2000 {
		attempt := attemptID(t)
		attempts = append(attempts, attempt)
		require.Nil(t, h.announce(t, sample.tryControl(attempt)))
	}

	lines := logs.dropLines()
	require.NotEmpty(t, lines)
	require.LessOrEqual(t, len(lines), dropLogBudget+1)

	for _, line := range lines {
		require.True(t, strings.Contains(line, string(transfer.ReasonTryNotYet)) ||
			strings.Contains(line, string(transfer.ReasonSelfTestTooSoon)), "a line names no reason: %s", line)
		require.NotContains(t, line, sample.accountID.String(), "a line names the frame's account")

		for _, attempt := range attempts {
			require.NotContains(t, line, attempt.String(), "a line names the frame's attempt")
		}
	}
}

// An activation request whose challenge does not decode is left
// unanswered on the account's path and on a try's alike, and logged within
// the drop log's budget: two thousand of them write at most the budget's
// lines and one more, each naming its reason and nothing the frame carried.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAnUndecodableChallengeStaysInsideTheDropLogBudget(t *testing.T) {
	logs := captureLog(t)

	sample := newFixture(t)
	workers := []*harness{newHarness(t), newRestoreHarness(t)}

	for i := range 2000 {
		control := sample.tryControl(attemptID(t))
		control.Canonical = []byte("not a challenge")

		require.Nil(t, workers[i%2].announce(t, control), "an undecodable challenge was answered")
	}

	var lines []string

	for line := range strings.SplitSeq(strings.TrimSpace(logs.buf.String()), "\n") {
		if strings.Contains(line, "challenge does not decode") {
			lines = append(lines, line)
		}
	}

	require.NotEmpty(t, lines)
	require.LessOrEqual(t, len(lines), 2*(dropLogBudget+1))

	for _, line := range lines {
		require.Contains(t, line, string(transfer.ReasonChallengeInvalid))
		require.Contains(t, line, `"level":"warn"`, "an undecodable challenge is not a warning to the operator")
		require.NotContains(t, line, "not a challenge", "a line names the frame's bytes")
	}
}

// Undecodable challenges are counted apart from the requests of transfer
// tries left unanswered: after a flood of them, the next try's request left
// unanswered still gets its line.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAFloodOfUndecodableChallengesLeavesTheTryDropLog(t *testing.T) {
	logs := captureLog(t)

	h := newRestoreHarness(t)
	sample := newFixture(t)

	for range 2000 {
		control := sample.tryControl(attemptID(t))
		control.Canonical = []byte("not a challenge")

		require.Nil(t, h.announce(t, control), "an undecodable challenge was answered")
	}

	h.noneStored()
	h.admitAs(func(workersannouncementresponder.TrySelfTestRequest) workersannouncementresponder.TrySelfTestAdmission {
		return silentWith(transfer.ReasonTryNotYet)
	})

	require.Nil(t, h.announce(t, sample.tryControl(attemptID(t))))

	lines := logs.dropLines()
	require.Len(t, lines, 1, "a try's request left unanswered got no line after the flood")
	require.Contains(t, lines[0], string(transfer.ReasonTryNotYet))
}

// ── routing by the binding ──────────────────────────────────────────────

// tryBinding is the binding of a live self-test of a try.
func tryBinding(attemptID ids.AttemptID, expires time.Time) mpc.AttemptBinding {
	return mpc.AttemptBinding{
		AttemptID:           attemptID,
		AccountID:           ids.AccountID(uuid.New()),
		AccountManifestHash: "sha256:" + strings.Repeat("b", 64),
		KeyEpoch:            1,
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		Kind:                account.AttemptKindActivation,
		ExpiresAtUnixMs:     expires.UnixMilli(),
		OfTry:               true,
	}
}

// openTryAttempt opens one live self-test of a try under binding.
func openTryAttempt(t *testing.T, h *harness, binding mpc.AttemptBinding) {
	t.Helper()

	h.ceremonies.EXPECT().Attempt(mock.Anything, binding.AttemptID).Return(nil, false, nil).Once()

	opened, err := h.relay.Open(t.Context(), binding, pairing.Roster{}, ids.SignerID(uuid.New()))
	require.NoError(t, err)
	t.Cleanup(opened.Release)
}

// A hub's abort of a live self-test of a try that names another account or
// manifest leaves the run alive and records nothing; one that names its own
// ends the self-test as aborted, through the self-tests of tries.
func TestAnAbortOfATrySelfTestEndsItWithoutEvidence(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	binding := tryBinding(attempt, testNow().Add(time.Minute))
	openTryAttempt(t, h, binding)

	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID: attempt, AccountID: ids.AccountID(uuid.New()), AccountManifestHash: binding.AccountManifestHash,
	}))
	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID: attempt, AccountID: binding.AccountID, AccountManifestHash: "sha256:" + strings.Repeat("c", 64),
	}))

	require.True(t, h.relay.Registered(attempt), "a mismatched abort ended the run")
	require.Empty(t, h.evidence.recorded, "a mismatched abort of a try's self-test recorded evidence")

	failed := make(chan terminalRow, 1)
	h.trySelfTests.EXPECT().Fail(mock.Anything, attempt, mock.Anything, mock.Anything).
		Run(func(_ context.Context, _ ids.AttemptID, state account.AttemptState, code string) {
			failed <- terminalRow{state: state, code: code}
		}).Return(true, nil).Once()

	require.NoError(t, h.worker.Abort(t.Context(), pairing.CeremonyAbort{
		AttemptID: attempt, AccountID: binding.AccountID, AccountManifestHash: binding.AccountManifestHash,
	}))

	row := waittest.Within(t, failed, recordWait, "the self-test was never ended")
	require.Equal(t, terminalRow{state: account.AttemptStateFailed, code: account.ReasonHubAborted}, row)
	require.False(t, h.relay.Registered(attempt), "the run outlived the abort that ended it")
}

// The lease of a live self-test of a try is read from the self-tests: a
// re-announcement with the same deadline changes nothing, and a later one
// reaches no further than the cap stored beside the self-test.
func TestALeaseOfATrySelfTestIsCappedByItsParent(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)

	attempt := attemptID(t)
	deadline := testNow().Add(2 * time.Minute)
	openTryAttempt(t, h, tryBinding(attempt, deadline))

	row := sample.tryRow(attempt, sample.tryChallenge(attempt), account.AttemptStateRunning)
	row.ExpiresAt = deadline
	h.trySelfTests.EXPECT().Attempt(mock.Anything, attempt).Return(row, tryParent(), true, nil).Times(2)

	require.NoError(t, h.worker.ExtendLease(t.Context(), attempt, deadline.UnixMilli()))

	held, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.True(t, live)
	require.Equal(t, deadline.UnixMilli(), held, "a re-announcement with the same deadline moved the lease")

	require.NoError(t, h.worker.ExtendLease(t.Context(), attempt, tryParent().Add(time.Hour).UnixMilli()))

	held, _ = h.relay.DeadlineUnixMsForTest(attempt)
	require.Equal(t, tryParent().UnixMilli(), held, "a later deadline went past the self-test's cap")
}

// The shutdown sweep ends a live self-test of a try as lost through the
// self-tests of tries, not the ceremony attempts.
func TestTheShutdownSweepEndsATrySelfTestThroughItsStore(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := attemptID(t)
	openTryAttempt(t, h, tryBinding(attempt, testNow().Add(time.Minute)))

	h.trySelfTests.EXPECT().Fail(mock.Anything, attempt, account.AttemptStateNativeStateLost,
		account.ReasonNativeStateLost).Return(true, nil).Once()

	require.NoError(t, h.worker.AbortNativeAttempts(t.Context()))
	require.False(t, h.relay.Registered(attempt))
}
