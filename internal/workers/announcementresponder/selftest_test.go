package announcementresponder_test

import (
	"bytes"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The bounds selftest.go holds the self-tests of changes and the lines of
// frames left unanswered to.
const (
	dropLogBudget          = 8
	changeSelfTestBudget   = 64
	changeSelfTestInterval = 30 * time.Second
)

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

// An activation request whose challenge does not decode is left unanswered
// and logged within the drop log's budget: two thousand of them write at most
// the budget's lines and one more, each a warning naming its reason and
// nothing the frame carried.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAnUndecodableChallengeStaysInsideTheDropLogBudget(t *testing.T) {
	logs := captureLog(t)

	h := newHarness(t)
	sample := newFixture(t)

	for range 2000 {
		control := sample.activationControl(attemptID(t))
		control.Canonical = []byte("not a challenge")

		require.Nil(t, h.announce(t, control), "an undecodable challenge was answered")
	}

	var lines []string

	for line := range strings.SplitSeq(strings.TrimSpace(logs.buf.String()), "\n") {
		if strings.Contains(line, "challenge does not decode") {
			lines = append(lines, line)
		}
	}

	require.NotEmpty(t, lines)
	require.LessOrEqual(t, len(lines), dropLogBudget+1)

	for _, line := range lines {
		require.Contains(t, line, "challenge_invalid")
		require.Contains(t, line, `"level":"warn"`, "an undecodable challenge is not a warning to the operator")
		require.NotContains(t, line, "not a challenge", "a line names the frame's bytes")
	}
}

// A vault invitation or an account certificate whose bytes do not decode
// names no subject to answer under: it is left unanswered with no error of
// the node's, and logged within the drop log's budget, each line a warning
// naming its reason and nothing the frame or the decoder said.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAnArtifactThatDoesNotDecodeStaysInsideTheDropLogBudget(t *testing.T) {
	logs := captureLog(t)

	h := newHarness(t)
	sample := newFixture(t)

	for range 1000 {
		invitation := sample.vaultControl()
		invitation.Canonical = []byte("not a vault manifest")

		frame, err := h.worker.Announce(t.Context(), invitation, nil)
		require.NoError(t, err, "an undecodable invitation was reported as a failure of the node")
		require.Nil(t, frame, "an undecodable invitation was answered")

		certificate := sample.certificateControl(sample.certificate(t), nil)
		certificate.Canonical = []byte("not a certificate")

		frame, err = h.worker.Announce(t.Context(), certificate, nil)
		require.NoError(t, err, "an undecodable certificate was reported as a failure of the node")
		require.Nil(t, frame, "an undecodable certificate was answered")
	}

	var lines []string

	for line := range strings.SplitSeq(strings.TrimSpace(logs.buf.String()), "\n") {
		if strings.Contains(line, "does not decode") {
			lines = append(lines, line)
		}
	}

	require.NotEmpty(t, lines)
	require.LessOrEqual(t, len(lines), dropLogBudget+1)

	for _, line := range lines {
		require.Contains(t, line, "artifact_invalid")
		require.Contains(t, line, `"level":"warn"`, "an undecodable artifact is not a warning to the operator")
		require.NotContains(t, line, "not a ", "a line names the frame's bytes")
		require.NotContains(t, line, `"error"`, "a line carries the decoder's text")
	}
}

// changeSelfTestControl is the hub's request of the self-test of a change's
// new shares at key epoch 1 under attemptID, by the fixture's quorum.
func (f *fixture) changeSelfTestControl(attemptID ids.AttemptID) pairing.Control {
	challenge := f.challenge(attemptID)
	challenge.KeyEpoch = 1

	return f.activationControlFor(challenge, attemptID)
}

// changeSelfTestRow is the self-test of a change stored under attemptID, in
// state.
func (f *fixture) changeSelfTestRow(attemptID ids.AttemptID, state account.AttemptState) *account.Attempt {
	row := f.attemptRow(attemptID, account.AttemptKindActivation, state)
	row.KeyEpoch = 1

	return row
}

// movingClock is a test's clock, moved by the test.
type movingClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *movingClock) read() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *movingClock) move(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(by)
}

// A self-test whose quorum does not name this node is refused check_failed,
// at key epoch zero and above it alike, before anything is read, stored or
// opened: no account, attempt, admission or native run is reached (the
// mocks are armed with nothing, and the admission of a change's self-test
// counts what reached it).
func TestASelfTestWhoseQuorumLacksTheNodeStoresNothing(t *testing.T) {
	t.Parallel()

	for name, control := range map[string]func(*fixture, ids.AttemptID) pairing.Control{
		"key epoch zero":  (*fixture).activationControl,
		"key epoch above": (*fixture).changeSelfTestControl,
	} {
		h := newHarness(t)
		sample := newFixture(t)
		h.identity.self = sample.roster[2]

		frame := control(sample, attemptID(t))
		answer := requireRefused(t, h.announce(t, frame), pairing.RefusalReasonCheckFailed)
		require.Equal(t, frame.AttemptID, answer.Subject.AttemptID, name)

		require.Empty(t, h.transfers.judged, "%s: the self-test reached the judgement", name)
		require.Zero(t, h.transfers.admissionsAsked(), "%s: the self-test reached the admission", name)
	}
}

// A self-test above key epoch zero runs under what its admission names: the
// stored attempt, the change run's manifest and version and the quorum as
// stored, and its success moves no epoch and is recorded activation_signed.
// Its answer is the attestation the store left.
func TestASelfTestOfAChangeRunsUnderItsRunAndMovesNoEpoch(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)

	attempt := attemptID(t)
	row := sample.changeSelfTestRow(attempt, account.AttemptStatePending)
	manifest := sample.accountM
	manifest.KeyEpoch = 1
	h.transfers.admit = func(request transfer.SelfTestRequest) transfer.SelfTestAdmitted {
		return transfer.SelfTestAdmitted{
			Attempt: row, Quorum: request.Quorum,
			Under: &transfer.SelfTestUnder{Manifest: &manifest, Version: sample.vaultManifest},
		}
	}

	begun := h.begin(t)
	result := workersannouncementresponder.ActivationResult{
		Attestation:     artifact.Signed{Canonical: []byte("attestation"), IdentitySignature: []byte("sig")},
		QuorumSignature: []byte("quorum signature"),
	}
	runs := h.runActivation(t, result, nil)

	succeeded := *row
	response := artifact.Response{Canonical: result.Attestation.Canonical,
		IdentitySignature: result.Attestation.IdentitySignature, QuorumSignature: result.QuorumSignature}.Encode()
	succeeded.State, succeeded.ResponseBytes = account.AttemptStateSucceeded, response
	outcomes := h.succeed(t, &succeeded)

	control := sample.changeSelfTestControl(attempt)
	requireResponse(t, h.announce(t, control), pairing.ResponseActivationAttestation)

	require.Equal(t, attempt, waittest.Within(t, begun, recordWait, "the self-test never began"))

	request := waittest.Within(t, runs, recordWait, "the self-test never ran")
	require.Same(t, row, request.Attempt)
	require.Equal(t, control.QuorumSignerIDs, request.Quorum)
	require.NotNil(t, request.Under)
	require.Equal(t, manifest.Hash(), request.Under.Manifest.Hash())
	require.Equal(t, sample.vaultManifest.Hash(), request.Under.Version.Hash())

	outcome := waittest.Within(t, outcomes, recordWait, "the self-test's result was never stored")
	require.Empty(t, outcome.EpochState, "a self-test of a change moved its epoch")
	require.Nil(t, outcome.Material)
	require.Equal(t, audit.EventTypeActivationSigned, outcome.AuditEvent)
}

// A live self-test of the account at the key epoch keeps the request silent
// while its stored deadline has not passed; one past it that this process
// does not run is ended deadline_passed, and the request goes on to the
// admission.
func TestALiveSelfTestKeepsTheRequestSilentUntilItsDeadline(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)

	live := sample.changeSelfTestRow(attemptID(t), account.AttemptStateRunning)
	h.transfers.judge = func(transfer.SelfTestRequest) transfer.SelfTestAdmitted {
		return transfer.SelfTestAdmitted{Live: live}
	}

	require.Nil(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))))
	require.Zero(t, h.transfers.admissionsAsked(), "a request behind a live self-test reached the admission")

	live.ExpiresAt = testNow().Add(-time.Second)
	failed := h.fail(t, true, nil)

	requireNotYet(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))), pairing.NotYetReasonWindowLimit)

	ended := waittest.Within(t, failed, recordWait, "the overdue self-test was never ended")
	require.Equal(t, terminalRow{state: account.AttemptStateExpired, failure: account.AttemptFailureDeadlinePassed},
		ended)
	require.Equal(t, 1, h.transfers.admissionsAsked())
}

// A live self-test this process runs keeps the request silent even past its
// stored deadline: its own lease ends it, and no other request ends it or
// reaches the admission (Fail is armed with nothing).
func TestALiveSelfTestThisProcessRunsIsNeverEndedByAnotherRequest(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)

	live := sample.changeSelfTestRow(attemptID(t), account.AttemptStateRunning)
	live.ExpiresAt = testNow().Add(-time.Second)

	h.ceremonies.EXPECT().Attempt(mock.Anything, live.AttemptID).Return(nil, false, nil).Twice()

	opened, err := h.relay.Open(t.Context(), mpc.AttemptBinding{
		AttemptID: live.AttemptID, AccountID: live.AccountID, KeyEpoch: 1,
		Kind: account.AttemptKindActivation, ExpiresAtUnixMs: testNow().Add(time.Minute).UnixMilli(),
	}, pairing.Roster{}, fixtureSelf)
	require.NoError(t, err)
	t.Cleanup(opened.Release)

	h.transfers.judge = func(transfer.SelfTestRequest) transfer.SelfTestAdmitted {
		return transfer.SelfTestAdmitted{Live: live}
	}

	require.Nil(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))))
	require.Zero(t, h.transfers.admissionsAsked(), "a request behind a running self-test reached the admission")
}

// The gate runs one self-test of a change at a time: a request that arrives
// while another is admitted and running is left unanswered and never reaches
// the admission.
func TestChangeSelfTestsRunOneAtATime(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)

	// The first admission holds its place until the test releases it; any
	// later one answers at once, so a gate that let it through fails the
	// assertions below instead of hanging.
	entered, release := make(chan struct{}), make(chan struct{})

	var asked atomic.Int64

	h.transfers.admit = func(transfer.SelfTestRequest) transfer.SelfTestAdmitted {
		if asked.Add(1) == 1 {
			close(entered)
			<-release
		}

		return transfer.SelfTestAdmitted{Refused: transfer.SelfTestReasonSelfTestLimit}
	}

	held := make(chan *pairing.SignerFrame, 1)

	go func() {
		frame, _ := h.worker.Announce(t.Context(), sample.changeSelfTestControl(attemptID(t)), nil)
		held <- frame
	}()

	<-entered
	require.Nil(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))), "a second self-test was answered")
	require.Equal(t, 1, h.transfers.admissionsAsked(), "a second self-test reached the admission")

	close(release)
	requireNotYet(t, waittest.Within(t, held, recordWait, "the first self-test never ended"),
		pairing.NotYetReasonWindowLimit)

	h.transfers.admit = nil
	requireNotYet(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))), pairing.NotYetReasonWindowLimit)
	require.Equal(t, 2, h.transfers.admissionsAsked(), "the gate was not left")
}

// The process admits 64 self-tests of changes per 30 seconds: the 65th
// request within them is left unanswered before the admission, and the
// budget comes back once the interval passed. A request refused before the
// gate takes nothing from it.
func TestChangeSelfTestsAdmitSixtyFourPerThirtySeconds(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	clock := &movingClock{now: testNow()}
	h.now = clock.read
	h.worker = newWorker(h.dependencies())
	sample := newFixture(t)

	refused := sample.changeSelfTestControl(attemptID(t))
	refused.DeadlineUnixMs = 0
	h.transfers.judge = func(request transfer.SelfTestRequest) transfer.SelfTestAdmitted {
		if request.DeadlineUnixMs == 0 {
			return transfer.SelfTestAdmitted{Refused: transfer.SelfTestReasonDeadlineMissing}
		}

		return transfer.SelfTestAdmitted{}
	}

	for range changeSelfTestBudget {
		requireRefused(t, h.announce(t, refused), pairing.RefusalReasonCheckFailed)
	}

	for range changeSelfTestBudget {
		requireNotYet(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))), pairing.NotYetReasonWindowLimit)
	}

	require.Equal(t, changeSelfTestBudget, h.transfers.admissionsAsked())
	require.Nil(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))), "a request past the budget was answered")
	require.Equal(t, changeSelfTestBudget, h.transfers.admissionsAsked(), "a request past the budget was admitted")

	clock.move(changeSelfTestInterval)

	requireNotYet(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))), pairing.NotYetReasonWindowLimit)
	require.Equal(t, changeSelfTestBudget+1, h.transfers.admissionsAsked(), "the budget never came back")
}

// Self-test requests of changes left unanswered are logged within the drop
// log's budget: two thousand of them write at most the budget's lines and
// one more, each naming its reason and nothing the frame carried.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestTheChangeSelfTestDropLogStaysInsideItsBudget(t *testing.T) {
	logs := captureLog(t)

	h := newHarness(t)
	sample := newFixture(t)

	live := sample.changeSelfTestRow(attemptID(t), account.AttemptStateRunning)
	h.transfers.judge = func(transfer.SelfTestRequest) transfer.SelfTestAdmitted {
		return transfer.SelfTestAdmitted{Live: live}
	}

	for range 2000 {
		require.Nil(t, h.announce(t, sample.changeSelfTestControl(attemptID(t))))
	}

	var lines []string

	for line := range strings.SplitSeq(strings.TrimSpace(logs.buf.String()), "\n") {
		if strings.Contains(line, "self-test request of a change") {
			lines = append(lines, line)
		}
	}

	require.NotEmpty(t, lines)
	require.LessOrEqual(t, len(lines), dropLogBudget+1)

	for _, line := range lines {
		require.Contains(t, line, "self_test_live")
		require.NotContains(t, line, live.AttemptID.String(), "a line names the stored attempt")
	}
}

// The self-test of a change keeps the deadline it was stored with: a hub's
// later deadline does not extend its lease, and nothing is read for it.
func TestTheSelfTestDeadlineIsNotExtended(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	attempt := ids.AttemptID(uuid.New())
	original := testNow().Add(time.Minute).UnixMilli()

	h.ceremonies.EXPECT().Attempt(mock.Anything, attempt).Return(nil, false, nil).Twice()

	opened, err := h.relay.Open(t.Context(), mpc.AttemptBinding{
		AttemptID: attempt, AccountID: ids.AccountID(uuid.New()), KeyEpoch: 1,
		Kind: account.AttemptKindActivation, ExpiresAtUnixMs: original,
	}, pairing.Roster{}, fixtureSelf)
	require.NoError(t, err)
	t.Cleanup(opened.Release)

	require.NoError(t, h.worker.ExtendLease(t.Context(), attempt, testNow().Add(time.Hour).UnixMilli()))

	deadline, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.True(t, live)
	require.Equal(t, original, deadline, "a self-test of a change was extended")
}
