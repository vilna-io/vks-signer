//nolint:testpackage // exercises the unexported admission queues (newControlQueue, newMPCQueue, admitControl, admitMPC) and refusal counters of the session writer.
package announcementresponder

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
)

func ceremony(t *testing.T) pairing.Control {
	t.Helper()

	return pairing.Control{
		Class:     pairing.ControlAccountManifest,
		AttemptID: ids.AttemptID(uuid.New()),
	}
}

// Coalescing is by identity digest, not by key. A re-announcement of something
// already queued adds no work and takes no slot, however full the lane is:
// refusing it would emit an overload error for work already accepted.
func TestControlLaneCoalescesAnIdenticalRepeatEvenWhenFull(t *testing.T) {
	t.Parallel()

	queue := newControlQueue(2)
	first, second := ceremony(t), ceremony(t)

	require.Equal(t, admissionQueued, queue.offer(first))
	require.Equal(t, admissionQueued, queue.offer(second))
	require.Equal(t, 2, queue.depth())

	require.Equal(t, admissionCoalesced, queue.offer(first), "an identical repeat was refused")
	require.Equal(t, 2, queue.depth(), "a repeat took a second slot")

	require.Equal(t, admissionFull, queue.offer(ceremony(t)),
		"a third distinct key was admitted into a lane of two")
}

// Different identities under the same semantic key must be refused rather
// than silently coalesced as a repeated announcement.
func TestControlLaneRefusesIdentityDriftUnderOneKey(t *testing.T) {
	t.Parallel()

	queue := newControlQueue(4)

	control := ceremony(t)
	control.Canonical = []byte("the challenge this attempt was announced with")
	require.Equal(t, admissionQueued, queue.offer(control))

	drifted := control
	drifted.Canonical = []byte("the challenge this attempt was announced witH")

	require.Equal(t, control.Key(), drifted.Key(), "the two announcements must share a semantic key")
	require.Equal(t, admissionConflict, queue.offer(drifted),
		"a contradiction under one key was accepted as an update")

	// And the queued announcement is untouched: the lane answers the one the
	// Hub actually got this signer to accept.
	taken, ok := queue.take(t.Context())
	require.True(t, ok)
	require.Equal(t, control.Canonical, taken.Canonical, "the drifted copy overwrote the queued one")
}

// A timing-only reannouncement extends the existing control without consuming
// another slot or changing its immutable identity.
func TestAReAnnouncementWithRestampedTimingCoalescesAndExtendsTheDeadline(t *testing.T) {
	t.Parallel()

	queue := newControlQueue(4)

	control := ceremony(t)
	control.StartsAtUnixMs = 10
	control.DeadlineUnixMs = 1000
	require.Equal(t, admissionQueued, queue.offer(control))

	// The Hub's next reconciliation pass: same attempt, restamped start,
	// deadline extended because the attempt is making progress.
	later := control
	later.StartsAtUnixMs = 500
	later.DeadlineUnixMs = 9000

	require.Equal(t, admissionCoalesced, queue.offer(later),
		"the Hub's own re-announcement was refused as a contradiction")
	require.Equal(t, 1, queue.depth(), "a re-announcement took a second slot")

	taken, ok := queue.take(t.Context())
	require.True(t, ok)
	require.Equal(t, int64(9000), taken.DeadlineUnixMs, "the extended deadline was dropped")
}

// The same, once a strand already holds it. The strand's own copy was taken
// before the extension arrived, so the lane records it: a deadline that only
// existed in a frame nobody kept is a deadline lost.
func TestAnInFlightControlAdoptsAnExtendedDeadline(t *testing.T) {
	t.Parallel()

	queue := newControlQueue(4)

	control := ceremony(t)
	control.DeadlineUnixMs = 1000
	require.Equal(t, admissionQueued, queue.offer(control))

	_, ok := queue.take(t.Context())
	require.True(t, ok)

	later := control
	later.DeadlineUnixMs = 9000
	require.Equal(t, admissionCoalesced, queue.offer(later),
		"a re-announcement of an in-flight control was refused as a contradiction")

	held, holding := queue.deadlineOf(control.AttemptID)
	require.True(t, holding)
	require.Equal(t, int64(9000), held, "the extension arrived while the strand held it and was dropped")

	// An EARLIER deadline never shortens what the lane holds: the Hub extends
	// on progress, and a stale frame overtaking a fresh one must not undo it.
	earlier := control
	earlier.DeadlineUnixMs = 5
	require.Equal(t, admissionCoalesced, queue.offer(earlier))

	held, holding = queue.deadlineOf(control.AttemptID)
	require.True(t, holding)
	require.Equal(t, int64(9000), held, "a stale re-announcement shortened the window")
}

// A key stays HELD while a strand works it. Deleting it at pop would let an
// exact duplicate arriving one instant later run concurrently on the other
// strand — two reactions to one announcement, which is exactly what a keyed
// lane exists to prevent.
func TestAKeyBeingWorkedStillCoalescesItsOwnDuplicate(t *testing.T) {
	t.Parallel()

	queue := newControlQueue(4)
	control := ceremony(t)

	require.Equal(t, admissionQueued, queue.offer(control))

	taken, ok := queue.take(t.Context())
	require.True(t, ok)
	require.Zero(t, queue.depth(), "the announcement is out of the queue")
	require.Equal(t, 1, queue.held(), "and still held by the strand working it")

	require.Equal(t, admissionCoalesced, queue.offer(control),
		"a duplicate was admitted while the original was still being worked")
	require.Zero(t, queue.depth())

	// Identity drift against an in-flight key is the same contradiction it is
	// against a queued one.
	drifted := taken
	drifted.KeyEpoch = taken.KeyEpoch + 1
	require.Equal(t, admissionConflict, queue.offer(drifted))

	// Only when the strand reports it done does the key become admissible
	// again — a re-announcement after a completed reaction is ordinary.
	queue.done(control.Key())
	require.Zero(t, queue.held())
	require.Equal(t, admissionQueued, queue.offer(control))
}

// The capacity bounds the keys the lane HOLDS, in either state. A key a strand
// is still working occupies the slot it occupied while queued, or a lane of
// one could hold unboundedly many in-flight reactions.
func TestHeldKeysCountAgainstTheCapacity(t *testing.T) {
	t.Parallel()

	queue := newControlQueue(1)

	require.Equal(t, admissionQueued, queue.offer(ceremony(t)))

	_, ok := queue.take(t.Context())
	require.True(t, ok)

	require.Equal(t, admissionFull, queue.offer(ceremony(t)),
		"a second key was admitted while the lane's only slot was still being worked")
}

// take answers false rather than blocking forever once the session ends, which
// is what lets a strand return without a close of its own.
func TestControlLaneReleasesItsStrandsWhenTheSessionEnds(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		queue := newControlQueue(1)
		ctx, cancel := context.WithCancel(t.Context())

		released := make(chan bool, 1)

		go func() {
			_, ok := queue.take(ctx)
			released <- ok
		}()

		cancel()

		ok := takeSettled(t, released, "a control strand never returned after the session ended")
		require.False(t, ok, "a released strand was handed a control that does not exist")
	})
}

// A saturated relay lane is not acknowledged and never blocks the reader. The
// Hub redelivers while the attempt is inside its deadline, so dropping here is
// the contract rather than a loss.
func TestRelayLaneRefusesRatherThanBlocking(t *testing.T) {
	t.Parallel()

	queue := newMPCQueue(1)

	require.True(t, queue.offer(mpcItem{envelope: &pairing.Envelope{}}))
	require.False(t, queue.offer(mpcItem{envelope: &pairing.Envelope{}}),
		"a saturated relay lane accepted a second item")
}

// newTestSession builds a session the way the runtime does, minus its tasks:
// the two lanes, the outbound queue, the admission generation and — the field
// a hand-written literal is easiest to forget — the SEND LEASE.
//
// A session without a lease cannot be fenced at all: every withdrawal takes
// the timeout path and logs the degraded mode, so a test that built one by
// hand would quietly exercise the one behaviour that is supposed to be
// exceptional. There is one constructor here for exactly that reason.
// unnamedSettings is the settings port for the internal tests, none of which
// are about a name: the row is absent, which is the never-named state and the
// one answer that can never end a session. It is a real double rather than a
// nil interface so a test that drives the writer's ticker reads a state
// instead of panicking on a dependency it did not know it needed.
type unnamedSettings struct{}

func (unnamedSettings) Get(context.Context) (*domainsettings.Settings, bool, error) {
	return nil, false, nil
}

func (unnamedSettings) SetHubName(
	context.Context, string, domainsettings.HubNameStatus, time.Time,
) error {
	return nil
}

// takeSettled takes the value on ch once the bubble has settled, failing with
// message when there is none: inside a bubble an event either happened by
// then or needs time the test has not let pass.
func takeSettled[T any](t *testing.T, ch <-chan T, message string) T {
	t.Helper()

	synctest.Wait()

	select {
	case value := <-ch:
		return value
	default:
		t.Fatal(message)

		var zero T

		return zero
	}
}

func newTestSession(control, mpc, outboundDepth int) *session {
	sess := &session{
		stream:           nil,
		config:           Config{},
		control:          newControlQueue(control),
		mpc:              newMPCQueue(mpc),
		outbound:         make(chan outbound, outboundDepth),
		signerID:         ids.SignerID(uuid.New()),
		controlReactions: nil,
		mpcReactions:     nil,
		generation:       1,
		settings:         unnamedSettings{},
		announcedName:    "",
		lastInbound:      atomic.Int64{},
		admission:        atomic.Uint64{},
		envelopeRefusals: atomic.Int64{},
		controlRefusals:  atomic.Int64{},
		sendLease:        make(chan struct{}, 1),
		cancel:           func() {},
		clock:            time.Now,
	}

	sess.admission.Store(sessionOpen)

	return sess
}

// The admission gate. Once the shutdown sequence has refused admission,
// nothing is queued and nothing is acknowledged: the frame stays due on the
// Hub for the next process, which is the whole point of not taking it.
func TestRefusedAdmissionQueuesNothing(t *testing.T) {
	t.Parallel()

	sess := newTestSession(8, 8, 8)
	sess.admitControl(t.Context(), ceremony(t))
	sess.admitMPC(mpcItem{envelope: &pairing.Envelope{}}, "envelope")

	require.Equal(t, 1, sess.control.depth())
	require.Len(t, sess.mpc.items, 1)

	require.True(t, sess.refuseAdmission(t.Context()), "the withdrawal could not take the send lease")
	sess.admitControl(t.Context(), ceremony(t))
	sess.admitMPC(mpcItem{envelope: &pairing.Envelope{}}, "envelope")

	require.Equal(t, 1, sess.control.depth(), "a control was queued after admission was refused")
	require.Len(t, sess.mpc.items, 1, "a relay frame was queued after admission was refused")
	require.Empty(t, sess.outbound, "a refused frame was answered instead of left due")
}

// A full lane answers the retryable overload error and mutates nothing
// locally; the Hub's next reconciliation pass is the retry.
func TestAFullControlLaneAnswersOverload(t *testing.T) {
	t.Parallel()

	sess := newTestSession(1, 1, 4)
	sess.generation = 9
	sess.admitControl(t.Context(), ceremony(t))
	sess.admitControl(t.Context(), ceremony(t))

	require.Equal(t, 1, sess.control.depth())

	select {
	case queued := <-sess.outbound:
		require.Equal(t, pairing.SignerFrameError, queued.frame.Kind)
		require.Equal(t, pairing.ErrorControlOverload, queued.frame.Error.Code)
		require.Equal(t, new(uint64(9)), queued.frame.Error.SessionGeneration)
	default:
		t.Fatal("a refused control was not answered with the retryable overload error")
	}
}

// The overload answer waits for the writer, and for the session, and for
// nothing else.
//
// The tempting third arm — a default that drops the frame when the lane is
// momentarily full — is what this must NOT have: a refusal the Hub never hears
// leaves it redelivering bytes this signer already rejected. What bounds the
// wait instead is the writer's own contract, and failing that, the session
// ending.
func TestTheOverloadAnswerWaitsForTheWriterAndOnlyTheSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		// A lane nobody drains: the writer is not running in this test.
		sess := newTestSession(0, 1, 0)

		ctx, cancel := context.WithCancel(t.Context())
		returned := make(chan struct{})

		go func() {
			defer close(returned)

			sess.admitControl(ctx, ceremony(t))
		}()

		// It is still waiting, because a refusal is not something to drop.
		// An hour of the bubble's clock passes first: past any bound this
		// session could put on the wait (its configuration is zero, and the
		// package's longest constant is the one-minute hello skew), so an
		// answer given up after any timeout would have returned by now.
		time.Sleep(time.Hour)
		synctest.Wait()
		select {
		case <-returned:
			t.Fatal("the overload answer was dropped instead of handed to the writer")
		default:
		}

		// A writer that arrives takes it.
		queued := takeSettled(t, sess.outbound, "the overload answer never reached the outbound lane")
		require.Equal(t, pairing.SignerFrameError, queued.frame.Kind)
		require.Equal(t, pairing.ErrorControlOverload, queued.frame.Error.Code)

		takeSettled(t, returned, "the reader never returned after the writer took the frame")

		cancel()
	})
}

// And the session ending is the other way out, so a reader is never left
// holding a refusal for a peer that has gone.
func TestTheOverloadAnswerIsReleasedWhenTheSessionEnds(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		sess := newTestSession(0, 1, 0)

		ctx, cancel := context.WithCancel(t.Context())
		returned := make(chan struct{})

		go func() {
			defer close(returned)

			sess.admitControl(ctx, ceremony(t))
		}()

		cancel()

		takeSettled(t, returned, "the reader was left holding a refusal after the session ended")
	})
}

// The correlation that survived the decode failure has to reach the log line,
// or the class-preserving decode buys nothing at this end: whoever has to find
// the announcement the Hub keeps failing to deliver needs the account and the
// attempt, and those are exactly what the adapter managed to keep.
func TestADroppedControlIsLoggedWithItsCorrelation(t *testing.T) {
	t.Parallel()

	account := ids.AccountID(uuid.New())
	attempt := ids.AttemptID(uuid.New())

	frame := pairing.HubFrame{
		Kind: pairing.HubFrameControl,
		Control: &pairing.Control{
			Class: pairing.ControlSigningAttempt, AccountID: account, AttemptID: attempt, KeyEpoch: 9,
		},
	}

	var out bytes.Buffer

	// A logger of this test's own: nothing here touches the global one, so
	// this test stays parallel with every other in the package.
	logger := zerolog.New(&out)
	describeDropped(logger.Warn(), frame).Msg("dropped")

	line := out.String()
	require.Contains(t, line, account.String(), "the log line names no account")
	require.Contains(t, line, attempt.String(), "the log line names no attempt")
	require.Contains(t, line, "signing_attempt")
	require.Contains(t, line, "\"key_epoch\":9")
}

// A frame with nothing decoded still logs, and says so without inventing
// identifiers it does not have.
func TestADroppedFrameWithNoCorrelationStillLogs(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	logger := zerolog.New(&out)

	describeDropped(logger.Warn(), pairing.HubFrame{Kind: pairing.HubFrameEnvelope}).Msg("dropped")

	require.Contains(t, out.String(), "envelope")
	require.NotContains(t, out.String(), "attempt_id")
}

// The refusal line is one an untrusted peer can ask for as fast as the socket
// allows. Speaking about every one of them would hand a hostile Hub this
// session's whole log budget, so the first few are spoken and the rest are
// counted.
func TestRefusalLoggingIsThrottledPerSession(t *testing.T) {
	t.Parallel()

	sess := newTestSession(1, 1, 1)

	spoken := 0

	for range maxLoggedRefusals {
		count, speak := sess.countEnvelopeRefusal()
		require.True(t, speak, "refusal %d was throttled inside the budget", count)

		spoken++
	}

	count, speak := sess.countEnvelopeRefusal()
	require.False(t, speak, "the budget did not end")
	require.Equal(t, int64(maxLoggedRefusals+1), count, "the count is what the throttled line reports")
	require.Equal(t, maxLoggedRefusals, spoken)

	// And the count keeps rising, so the periodic line has something to say.
	for range 10 {
		count, speak = sess.countEnvelopeRefusal()
		require.False(t, speak)
	}

	require.Equal(t, int64(maxLoggedRefusals+11), count)
}

// The two planes have their own budgets, and that is what keeps a Hub flooding
// one of them from silencing the first refusal of the other.
func TestTheEnvelopeAndControlRefusalBudgetsAreCountedApart(t *testing.T) {
	t.Parallel()

	sess := newTestSession(1, 1, 1)

	// A Hub spends the whole envelope budget and then some.
	for range maxLoggedRefusals + 5 {
		sess.countEnvelopeRefusal()
	}

	count, speak := sess.countControlRefusal()
	require.True(t, speak, "the first malformed control announcement was silenced by malformed envelopes")
	require.Equal(t, int64(1), count, "the control plane started from the envelope plane's count")
}

// An acknowledgement produced by a delivery that was still in flight when the
// shutdown withdrew admission is not written at all.
//
// The two halves of that promise are made in two places: the relay plane
// refuses to admit into an attempt the shutdown has closed, and this one
// refuses to put the promise on the wire. Only this half covers the frame that
// was already produced when admission fell, and the cost of missing it is
// specific: the Hub treats an acknowledged message as delivered and never
// sends it again, so the process taking over never sees those bytes.
//
// Everything else is still answered. A refusal states a fact about bytes,
// which the shutdown does not make untrue.
func TestAnAcknowledgementIsNotWrittenAfterAdmissionIsWithdrawn(t *testing.T) {
	t.Parallel()

	sess := newTestSession(1, 1, 4)

	receipt := pairing.SignerFrame{
		Kind:          pairing.SignerFrameRelayAccepted,
		RelayAccepted: &pairing.RelayReceipt{MessageID: ids.MessageID{}, AttemptID: ids.AttemptID{}},
	}
	refusal := pairing.SignerFrame{
		Kind:  pairing.SignerFrameError,
		Error: &pairing.ProtocolError{Code: pairing.ErrorInvalidEnvelope, Message: "bent bytes"},
	}

	sess.answer(t.Context(), receipt)
	require.Len(t, sess.outbound, 1, "an acknowledgement was dropped while the session was admitting")

	require.True(t, sess.refuseAdmission(t.Context()), "the withdrawal could not take the send lease")

	sess.answer(t.Context(), receipt)
	require.Len(t, sess.outbound, 1, "a promise this session cannot keep was written to the Hub")

	sess.answer(t.Context(), refusal)
	require.Len(t, sess.outbound, 2, "a refusal was dropped by the shutdown that does not make it untrue")
}

// Two lane entries for one attempt answer with the LATER deadline, never with
// whichever the map yielded first.
//
// One attempt has one control key today, so this is not a state the Hub can
// produce — which is exactly why the rule has to be written down rather than
// left to iteration order: the lane's own coalescing rule is "later wins", and
// the day a second class carries an attempt id the answer must already be
// deterministic.
func TestTheHeldDeadlineForOneAttemptIsTheLatestTheLaneHolds(t *testing.T) {
	t.Parallel()

	queue := newControlQueue(4)
	attempt := ids.AttemptID(uuid.New())

	// The LATER deadline goes into the lane that is scanned SECOND. A scan
	// that stopped at its first match would answer with the earlier one every
	// time, so the mutation this test exists for is not left to map order:
	// working is taken by a strand, queued is what waits.
	later := ceremony(t)
	later.AttemptID = attempt
	later.Class = pairing.ControlActivationRequest
	later.DeadlineUnixMs = 9000
	require.Equal(t, admissionQueued, queue.offer(later))

	taken, ok := queue.take(t.Context())
	require.True(t, ok)
	require.Equal(t, int64(9000), taken.DeadlineUnixMs, "the wrong control moved to the working lane")

	earlier := ceremony(t)
	earlier.AttemptID = attempt
	earlier.DeadlineUnixMs = 1000
	require.Equal(t, admissionQueued, queue.offer(earlier),
		"the two entries did not take separate slots, so this test proves nothing")

	require.Equal(t, 1, queue.depth(), "the earlier control is not the one waiting")

	held, holding := queue.deadlineOf(attempt)
	require.True(t, holding)
	require.Equal(t, int64(9000), held,
		"the lane answered with the first entry it scanned instead of the latest it holds")
}

// Undecodable frames retain bounded correlation for logging and receive a
// reply only where the protocol defines one: an envelope its stream error, a
// control check_failed about the subject it still names. They must not terminate the
// process. Exercise every inbound class so newly added classes cannot bypass
// this failure handling.
func TestUndecodableFrameIsLoggedNotFatal(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.New())
	attemptID := ids.AttemptID(uuid.New())
	messageID := ids.MessageID(uuid.New())

	cases := map[string]struct {
		frame pairing.HubFrame
		// answered says whether the frame earns an answer: the relay envelope
		// its stream error, a control that still names a subject its refusal.
		answered bool
		// named is what the log line must carry for the drop to be findable.
		named []string
	}{
		"hello": {
			frame: pairing.HubFrame{Kind: pairing.HubFrameHello},
			named: []string{"hello"},
		},
		"heartbeat": {
			frame: pairing.HubFrame{Kind: pairing.HubFrameHeartbeat},
			named: []string{"heartbeat"},
		},
		"control": {
			frame: pairing.HubFrame{
				Kind: pairing.HubFrameControl,
				Control: &pairing.Control{
					Class: pairing.ControlAccountManifest, AccountID: accountID,
					AttemptID: attemptID, KeyEpoch: 3,
				},
			},
			answered: true,
			named:    []string{"account_manifest", accountID.String(), attemptID.String(), "\"key_epoch\":3"},
		},
		"envelope": {
			frame: pairing.HubFrame{
				Kind: pairing.HubFrameEnvelope,
				Envelope: &pairing.Envelope{
					AccountID: accountID, AttemptID: attemptID, MessageID: messageID,
				},
			},
			answered: true,
			named:    []string{"envelope"},
		},
		"relay stored": {
			frame: pairing.HubFrame{
				Kind:        pairing.HubFrameRelayStored,
				RelayStored: &pairing.RelayReceipt{MessageID: messageID, AttemptID: attemptID},
			},
			named: []string{"relay_stored"},
		},
		"error": {
			frame: pairing.HubFrame{
				Kind:  pairing.HubFrameError,
				Error: &pairing.ProtocolError{Code: pairing.ErrorInvalidEnvelope, AttemptID: attemptID},
			},
			named: []string{"error"},
		},
	}

	require.Len(t, cases, len(declaredHubFrameKinds()),
		"a declared inbound class has no undecodable case here")

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cause := undecodableCause()

			// Do not also attach the process-terminal sentinel to a malformed field.
			require.ErrorIs(t, cause, pairing.ErrUndecodableFrame)
			require.NotErrorIs(t, cause, pairing.ErrUnmappableFrame)

			// Logged, with what survived. A logger of this test's own: nothing
			// here touches the global one.
			var out bytes.Buffer

			logger := zerolog.New(&out)

			describeDropped(logger.Warn().Err(cause), tc.frame).Msg("dropped")

			for _, want := range tc.named {
				require.Contains(t, out.String(), want, "the log line does not name %s", want)
			}

			// And refused rather than fatal: the session still admits work
			// afterwards, and answers only where it has something to say.
			sess := newTestSession(4, 4, 4)
			sess.refuseFrame(t.Context(), tc.frame, cause)

			require.True(t, sess.admits(), "an undecodable frame withdrew this session's admission")

			if !tc.answered {
				require.Empty(t, sess.outbound,
					"a class with no attempt-scoped code in the contract was answered anyway")

				return
			}

			require.Len(t, sess.outbound, 1)

			answer := (<-sess.outbound).frame
			if tc.frame.Kind == pairing.HubFrameControl {
				require.Equal(t, pairing.SignerFrameAnswer, answer.Kind)
				require.Equal(t, pairing.Refused(pairing.RefusalReasonCheckFailed), answer.Answer.Verdict)
				require.Equal(t, accountID, answer.Answer.Subject.AccountID)
				require.Equal(t, attemptID, answer.Answer.Subject.AttemptID)

				return
			}

			require.Equal(t, pairing.SignerFrameError, answer.Kind)
			require.Equal(t, pairing.ErrorInvalidEnvelope, answer.Error.Code)
			require.True(t, answer.Error.AttemptID.IsZero(),
				"a frame this signer could not read named the attempt its label claims")
			require.Equal(t, messageID, answer.Error.MessageID)
			require.NotNil(t, answer.Error.SessionGeneration, "the session did not stamp its generation")
		})
	}
}

// A control that breaks the relay schema is refused check_failed about the
// subject its class-preserving decode kept, and dropped only when it names
// none: a closure names its account, a vault lineage carries nothing past its
// class.
func TestASchemaBrokenControlIsRefusedAboutItsSubjectOrDropped(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.New())

	closure := pairing.HubFrame{
		Kind:    pairing.HubFrameControl,
		Control: &pairing.Control{Class: pairing.ControlAccountClosed, AccountID: accountID},
	}

	sess := newTestSession(4, 4, 4)
	sess.refuseFrame(t.Context(), closure, undecodableCause())
	require.Len(t, sess.outbound, 1)

	answer := (<-sess.outbound).frame
	require.Equal(t, pairing.SignerFrameAnswer, answer.Kind)
	require.Equal(t, pairing.Refused(pairing.RefusalReasonCheckFailed), answer.Answer.Verdict)
	require.Equal(t, pairing.AnswerSubjectKindAccount, answer.Answer.Subject.Kind)
	require.Equal(t, accountID, answer.Answer.Subject.AccountID)

	lineage := pairing.HubFrame{
		Kind:    pairing.HubFrameControl,
		Control: &pairing.Control{Class: pairing.ControlVaultLineage},
	}

	sess = newTestSession(4, 4, 4)
	sess.refuseFrame(t.Context(), lineage, undecodableCause())
	require.Empty(t, sess.outbound, "a control naming no subject was answered")
	require.True(t, sess.admits())
}

// undecodableCause is the shape the adapter produces for a field it could not
// read inside a class the contract declares.
func undecodableCause() error {
	return werr.Wrapf(pairing.ErrUndecodableFrame, "decoding account_id")
}

// declaredHubFrameKinds is every inbound class the contract declares, which is
// every kind except the zero "unknown" one -- a frame this signer cannot
// classify at all is the OTHER sentinel and does end the session.
func declaredHubFrameKinds() []pairing.HubFrameKind {
	return []pairing.HubFrameKind{
		pairing.HubFrameHello,
		pairing.HubFrameHeartbeat,
		pairing.HubFrameControl,
		pairing.HubFrameEnvelope,
		pairing.HubFrameRelayStored,
		pairing.HubFrameError,
	}
}
