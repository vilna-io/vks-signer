//nolint:testpackage // exercises the unexported outbound relay path (relayAnswer, wireEnvelope, endAttempt, failNative) over collecting sessions.
package announcementresponder

import (
	"context"
	"crypto/rand"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Exact envelope bytes remain in memory until RelayStored confirms them and
// are resent across reconnects. They must not persist beyond the native
// attempt's process lifetime.

// collectingSession is one attached session: it records every frame offered to
// it, and answers nothing from its directory.
type collectingSession struct {
	mu     sync.Mutex
	frames []pairing.SignerFrame
}

func (*collectingSession) ResolveSigners(
	context.Context, []ids.SignerID,
) ([]pairing.SignerBundle, error) {
	return nil, nil
}

func (s *collectingSession) link() Link {
	return Link{Send: s.send, Directory: s}
}

func (s *collectingSession) send(frame pairing.SignerFrame) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.frames = append(s.frames, frame)

	return true
}

// sent reports the message ids this session was asked to carry, in order.
func (s *collectingSession) sent() []ids.MessageID {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]ids.MessageID, 0, len(s.frames))

	for _, frame := range s.frames {
		if frame.Kind == pairing.SignerFrameEnvelope {
			out = append(out, frame.Envelope.MessageID)
		}
	}

	return out
}

// An envelope goes out on the attached session, and stays in memory until the
// Hub says it holds it. Without the retention a disconnect between the send
// and the Hub's durable insert loses a round-message with nobody noticing.
func TestAnUnstoredEnvelopeIsResentOnEveryReconnect(t *testing.T) {
	t.Parallel()

	t.Run("concurrent sealing preserves the pair", func(t *testing.T) { t.Parallel(); assertConcurrentPairOrder(t) })
	t.Run(
		"a rejected local offer preserves the predecessor",
		func(t *testing.T) { t.Parallel(); assertCongestedPairOrder(t) },
	)

	fixture := newRelayFixture(t)

	first := &collectingSession{mu: sync.Mutex{}, frames: nil}
	detach := fixture.relay.Attach(first.link())

	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("round one")))
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("round two")))

	carried := first.sent()
	require.Len(t, carried, 2)

	detach.Withdraw()

	// The Hub confirms the first one only. What the next session carries is
	// what it never confirmed.
	require.NoError(t, fixture.relay.Stored(t.Context(),
		pairing.RelayReceipt{MessageID: carried[0], AttemptID: fixture.binding.AttemptID}))

	second := &collectingSession{mu: sync.Mutex{}, frames: nil}
	detachment := fixture.relay.Attach(second.link())
	t.Cleanup(detachment.Withdraw)

	require.Eventually(t, retrying(detachment, func() bool {
		return len(second.sent()) > 0
	}), 2*time.Second, time.Millisecond)
	require.Equal(t, []ids.MessageID{carried[1]}, second.sent(),
		"the reconnect resent the wrong set of envelopes")
}

// A receipt for a message this process is not holding changes nothing. The Hub
// repeats a receipt whenever a sender repeats an envelope, and one naming an
// attempt already over is ordinary rather than exceptional.
func TestARelayStoredForSomethingUnknownChangesNothing(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	session := &collectingSession{mu: sync.Mutex{}, frames: nil}
	detachment := fixture.relay.Attach(session.link())
	defer detachment.Withdraw()

	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("round one")))

	require.NoError(t, fixture.relay.Stored(t.Context(), pairing.RelayReceipt{
		MessageID: ids.MessageID(uuid.New()), AttemptID: fixture.binding.AttemptID,
	}), "an unknown message id was reported as a failure")

	require.NoError(t, fixture.relay.Stored(t.Context(), pairing.RelayReceipt{
		MessageID: session.sent()[0], AttemptID: ids.AttemptID(uuid.New()),
	}), "a receipt for another attempt was reported as a failure")

	next := &collectingSession{mu: sync.Mutex{}, frames: nil}
	reattached := fixture.relay.Attach(next.link())
	defer reattached.Withdraw()

	require.Eventually(t, retrying(reattached, func() bool { return len(next.sent()) > 0 }),
		2*time.Second, time.Millisecond)
	require.Equal(t, session.sent()[:1], next.sent(), "a receipt nobody sent released a retained envelope")
}

// An envelope sealed while no session is attached is still retained, and the
// next session carries it. There is nothing to fail against: the send
// succeeded, and what makes it arrive is the retention.
func TestAnEnvelopeSealedWithNoSessionIsCarriedByTheNextOne(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("no session yet")))

	session := &collectingSession{mu: sync.Mutex{}, frames: nil}
	detachment := fixture.relay.Attach(session.link())
	defer detachment.Withdraw()

	require.Eventually(t, retrying(detachment, func() bool { return len(session.sent()) > 0 }),
		2*time.Second, time.Millisecond)
	require.Len(t, session.sent(), 1, "an envelope sealed before the session was lost")
}

// One attempt id, one live transport. A second registration would deliver
// every envelope its peers send into whichever transport was registered last,
// while the first waits out its deadline for messages that already arrived.
func TestASecondRegistrationOfOneAttemptIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	_, err := fixture.relay.Open(t.Context(), fixture.binding, pairing.Roster{}, fixture.self.signerID)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrJobBusy)
}

// Shutdown ends every live computation and names what it ended, so the caller
// can move those attempt rows to a terminal state. A Receive still waiting is
// released rather than left to its own deadline.
func TestAbortingEndsEveryLiveAttemptAndNamesIt(t *testing.T) {
	t.Parallel()

	// The row is native_state_lost because that is what the caller writes for
	// an aborted attempt (Worker.AbortNativeAttempts): an envelope arriving
	// afterwards must be told the attempt is over, not held for a redelivery
	// that will never be admitted.
	lost := &account.Attempt{State: account.AttemptStateNativeStateLost}
	fixture := newRelayFixtureWith(t, storedAttempts{row: lost})
	lost.AttemptID = fixture.binding.AttemptID
	lost.AccountID = fixture.binding.AccountID

	waiting := make(chan error, 1)

	go func() {
		_, err := fixture.live.Receive(fixture.peer.signerID)
		waiting <- err
	}()

	aborted := fixture.relay.AbortNativeAttempts()

	require.Len(t, aborted, 1)
	require.Equal(t, fixture.binding.AttemptID, aborted[0].AttemptID)
	require.Equal(t, account.AttemptKindDKG, aborted[0].Kind)

	// PROMPTLY, which is the whole of shutdown step 6's bound: a receive left
	// to its own deadline returns an error too, a minute later, long after the
	// process was supposed to be gone.
	select {
	case err := <-waiting:
		require.Error(t, err, "a waiting receive survived the abort")
	case <-time.After(5 * time.Second):
		t.Fatal("the abort left a waiting receive to its own deadline")
	}

	// The registry is empty afterwards, so an envelope for that attempt is
	// answered from the row it left behind.
	answer := fixture.fromRow(t, fixture.sealed(t, fixture.header(1), []byte("late")))
	require.Equal(t, pairing.SignerFrameAnswer, answer.Kind)
	require.Equal(t, pairing.Refused(pairing.RefusalReasonAttemptFailed), answer.Answer.Verdict)
}

// terminalAttempts records the terminal states one shutdown wrote.
type terminalAttempts struct {
	ceremonies []terminalWrite
	signings   []terminalWrite
}

type terminalWrite struct {
	attemptID ids.AttemptID
	state     account.AttemptState
	failure   account.AttemptFailure
}

// Shutdown step 6: the live native computation ends AND its attempt row is
// moved to a terminal state, through the service that owns its kind.
//
// The failure is load-bearing rather than descriptive: native_state_lost is
// one of the failures a replacement attempt may follow, so a shutdown that
// recorded anything else would strand the ceremony until its immutable parent
// expired.
func TestAShutdownEndsEveryLiveAttemptAsNativeStateLost(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	written := &terminalAttempts{ceremonies: nil, signings: nil}

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	require.NoError(t, worker.AbortNativeAttempts(t.Context()))

	require.Equal(t, []terminalWrite{{
		attemptID: fixture.binding.AttemptID,
		state:     account.AttemptStateNativeStateLost,
		failure:   account.AttemptFailureNativeStateLost,
	}}, written.ceremonies)
	require.Empty(t, written.signings, "a key generation was ended through the transaction service")
}

// A signing attempt is ended through the transaction service instead, because
// that is where a transaction's own attempt lives.
func TestAShutdownEndsASigningAttemptThroughItsOwnService(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	written := &terminalAttempts{ceremonies: nil, signings: nil}

	signing := fixture.binding
	signing.AttemptID = ids.AttemptID(uuid.New())
	signing.Kind = account.AttemptKindSigning

	opened, err := fixture.relay.Open(t.Context(), signing, pairing.Roster{}, fixture.self.signerID)
	require.NoError(t, err)

	defer opened.Release()

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	require.NoError(t, worker.AbortNativeAttempts(t.Context()))

	require.Len(t, written.signings, 1)
	require.Equal(t, signing.AttemptID, written.signings[0].attemptID)
	require.Equal(t, account.AttemptStateNativeStateLost, written.signings[0].state)
}

// ceremonyFailures and signingFailures record the one call each that a
// shutdown makes. The embedded interface supplies every other method: calling
// one panics, which is the assertion that the shutdown path touches nothing
// else.
type ceremonyFailures struct {
	Ceremonies

	into *terminalAttempts
	// lost makes the write report that another transition recorded this
	// attempt first, which is what the loser of a terminal race sees.
	lost bool
	// failing is the persistence failure a transient database fault produces:
	// nothing was written and the row is still RUNNING.
	failing error
}

func (c ceremonyFailures) Fail(
	_ context.Context, attemptID ids.AttemptID, state account.AttemptState, failure account.AttemptFailure,
) (bool, error) {
	c.into.ceremonies = append(c.into.ceremonies,
		terminalWrite{attemptID: attemptID, state: state, failure: failure})

	if c.failing != nil {
		return false, c.failing
	}

	return !c.lost, nil
}

type signingFailures struct {
	Transactions

	into *terminalAttempts
}

func (s signingFailures) FailSigning(
	_ context.Context, attemptID ids.AttemptID, state account.AttemptState, failure account.AttemptFailure,
) (bool, error) {
	s.into.signings = append(s.into.signings,
		terminalWrite{attemptID: attemptID, state: state, failure: failure})

	return true, nil
}

// ctxCheckingCeremonies is Ceremonies with only Fail implemented, so a test
// can look at the exact context endAttempt wrote under rather than merely
// whether the write reported an error.
type ctxCheckingCeremonies struct {
	Ceremonies

	fail func(
		ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, failure account.AttemptFailure,
	) (bool, error)
}

func (c ctxCheckingCeremonies) Fail(
	ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, failure account.AttemptFailure,
) (bool, error) {
	return c.fail(ctx, attemptID, state, failure)
}

// The terminal row endAttempt writes must not be lost because the context a
// condition arrived under is the same one that just ended -- Abort and
// Deliver are both reached through the same session-derived context a
// dropped stream cancels (relayplane.go), and endAttempt runs
// w.relay.Abort BEFORE this write, so a lost write here also escapes the
// drain hook AbortNativeAttempts: the row would stay RUNNING until its
// deadline. Same defect refuseExecution had before this task, same fix.
func TestEndAttemptWriteSurvivesACancelledContext(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)

	type recordedWrite struct {
		state   account.AttemptState
		failure account.AttemptFailure
	}

	failed := make(chan recordedWrite, 1)

	worker := New(Dependencies{
		Ceremonies: ctxCheckingCeremonies{
			Ceremonies: nil,
			fail: func(
				ctx context.Context, _ ids.AttemptID, state account.AttemptState, failure account.AttemptFailure,
			) (bool, error) {
				require.NoError(t, ctx.Err(),
					"endAttempt wrote the terminal row under the session's own cancelled context, not its own")
				failed <- recordedWrite{state: state, failure: failure}

				return true, nil
			},
		},
		Transactions: nil,
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	session, cancelSession := context.WithCancel(t.Context())
	cancelSession()

	err := worker.Abort(session, pairing.CeremonyAbort{
		AttemptID:           fixture.binding.AttemptID,
		AccountID:           fixture.binding.AccountID,
		AccountManifestHash: fixture.binding.AccountManifestHash,
	})
	require.NoError(t, err)

	select {
	case row := <-failed:
		require.Equal(t, account.AttemptStateFailed, row.state)
		require.Equal(t, account.AttemptFailureReplaced, row.failure)
	case <-time.After(5 * time.Second):
		t.Fatal("the failure was never recorded")
	}
}

// A stream error this signer produces about an AUTHENTICATED envelope of a
// live attempt ends that attempt here: a participant signed bytes that
// contradict the attempt, and no redelivery repairs that.
func TestALocalRefusalEndsTheAttemptItWasAbout(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	written := &terminalAttempts{ceremonies: nil, signings: nil}

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	header := fixture.header(1)
	first := fixture.sealed(t, header, []byte("the first message"))
	second := fixture.sealed(t, header, []byte("a different message"))

	admitted, err := worker.Deliver(t.Context(), first)
	require.NoError(t, err)
	require.Equal(t, pairing.SignerFrameRelayAccepted, admitted.Kind)
	require.Empty(t, written.ceremonies, "an admitted envelope ended the attempt")

	replay, err := worker.Deliver(t.Context(), second)
	require.NoError(t, err)
	require.Equal(t, pairing.ErrorEnvelopeReplay, replay.Error.Code)
	require.Equal(t, fixture.binding.AttemptID, replay.Error.AttemptID)

	require.Equal(t, []terminalWrite{{
		attemptID: fixture.binding.AttemptID,
		state:     account.AttemptStateNativeStateLost,
		failure:   account.AttemptFailureNativeStateLost,
	}}, written.ceremonies, "the replay was refused on the wire and nowhere else")
}

// A refusal this signer produced about a live attempt leaves that attempt
// REMINTABLE. The bent envelope is INVALID_ENVELOPE, a statement about the
// BYTES, and that is what the wire says; the row records what is true of the
// ATTEMPT once the refusal has ended it, that its native state is gone, one of
// the failures a replacement may follow.
func TestALocalRefusalLeavesTheAttemptRemintable(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	written := &terminalAttempts{ceremonies: nil, signings: nil}

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	header := fixture.header(1)
	header.KeyEpoch = 7

	refused, err := worker.Deliver(t.Context(), fixture.sealed(t, header, []byte("another epoch")))
	require.NoError(t, err)
	require.Equal(t, pairing.ErrorInvalidEnvelope, refused.Error.Code)
	require.Equal(t, fixture.binding.AttemptID, refused.Error.AttemptID)

	require.Equal(t, []terminalWrite{{
		attemptID: fixture.binding.AttemptID,
		state:     account.AttemptStateNativeStateLost,
		failure:   account.AttemptFailureNativeStateLost,
	}}, written.ceremonies)

	recorded := &account.Attempt{
		AttemptID: written.ceremonies[0].attemptID,
		State:     written.ceremonies[0].state,
		ErrorCode: null.From(written.ceremonies[0].failure.String()),
	}
	require.True(t, recorded.Remintable(),
		"one bent header ended this account epoch's key generation for good")
}

// A refusal about an envelope whose HEADER DID NOT DECODE ends no attempt at
// all, however its routing projections are labelled.
//
// Those projections are labels the sender never signed, put on the frame so
// the Hub can find the bytes it relayed. Acting on them would let anything
// that can write an attempt id — the Hub itself, without a key — end whichever
// live attempt it named by sending one undecodable envelope.
func TestARefusalForAnUndecodableHeaderEndsNoAttempt(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	written := &terminalAttempts{ceremonies: nil, signings: nil}

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	// The projections still name this signer's live attempt; only the signed
	// bytes they summarise are gone.
	bad := fixture.sealed(t, fixture.header(1), []byte("truncated"))
	bad.HeaderCanonical = bad.HeaderCanonical[:len(bad.HeaderCanonical)/2]

	refused, err := worker.Deliver(t.Context(), bad)
	require.NoError(t, err)

	// Nothing here was signed, so the error names the message alone.
	require.Equal(t, pairing.ErrorInvalidEnvelope, refused.Error.Code)
	require.True(t, refused.Error.AttemptID.IsZero(),
		"an unsigned label made this signer name an attempt")
	require.False(t, refused.Error.MessageID.IsZero(),
		"the label the Hub needs to find its own frame was dropped")

	require.Empty(t, written.ceremonies, "an unsigned label ended an attempt")
	require.Empty(t, written.signings)

	// And the attempt is still live: the next well-formed envelope is admitted.
	admitted, err := worker.Deliver(t.Context(),
		fixture.sealed(t, fixture.header(1), []byte("still live")))
	require.NoError(t, err)
	require.Equal(t, pairing.SignerFrameRelayAccepted, admitted.Kind)
}

// haltedEnvelopes stops one delivery inside OpenEnvelope: past the registry
// lookup, before admission. It is the only place a test can hold a delivery
// that already holds a pointer to the live attempt.
type haltedEnvelopes struct {
	Envelopes

	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *haltedEnvelopes) OpenEnvelope(
	ctx context.Context, value *envelope.Envelope, sender identity.PublicKey,
) ([]byte, error) {
	h.once.Do(func() {
		close(h.entered)
		<-h.release
	})

	return h.Envelopes.OpenEnvelope(ctx, value, sender)
}

// awaitEntered blocks until one delivery is held inside OpenEnvelope, and
// says so by name if none ever arrives there.
//
// A bare receive would hang instead. What keeps deliveries arriving here is
// an ordering property — authentication runs before anything judges the
// envelope against the attempt — and a change to it must fail as itself
// rather than as the package's ten-minute timeout.
//
// Ten seconds is far above what a held delivery needs — the whole package
// runs in a few seconds — so load cannot spend it.
func (h *haltedEnvelopes) awaitEntered(t *testing.T) {
	t.Helper()

	select {
	case <-h.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no delivery was held inside the identity capability")
	}
}

// A delivery that is already in flight when the shutdown runs is never
// acknowledged, and the ordering that makes that true is fixed rather than
// lucky: the abort closes each attempt UNDER the registry's own lock, before
// removing it, so a delivery holding a pointer it looked up a moment earlier
// finds it closed.
//
// The acknowledgement is a promise that the message reached a live
// computation. One sent here would be a promise this process is about to stop
// keeping — and the Hub, holding it, would never redeliver those bytes to the
// process that takes over.
func TestADeliveryThatRacesTheShutdownIsNotAcknowledged(t *testing.T) {
	t.Parallel()

	halted := &haltedEnvelopes{
		Envelopes: nil, entered: make(chan struct{}), release: make(chan struct{}), once: sync.Once{},
	}

	fixture := newUnopenedFixtureWith(t, storedAttempts{row: nil}, func(base Envelopes) Envelopes {
		halted.Envelopes = base

		return halted
	})
	fixture.open(t)

	type delivery struct {
		answered relayAnswer
		err      error
	}

	answers := make(chan delivery, 1)
	env := fixture.sealed(t, fixture.header(1), []byte("in flight"))

	go func() {
		answered, err := fixture.relay.deliver(t.Context(), env)
		answers <- delivery{answered: answered, err: err}
	}()

	halted.awaitEntered(t)

	// The whole shutdown step runs while the delivery is held, so the test
	// observes the state the abort LEAVES rather than a window inside it.
	require.Len(t, fixture.relay.AbortNativeAttempts(), 1)
	close(halted.release)

	select {
	case got := <-answers:
		require.NoError(t, got.err)
		require.Nil(t, got.answered.Frame, "a shutdown-raced delivery was acknowledged")

		// The path travels with the frame: this delivery authenticated its
		// envelope and reached the live attempt, and the silence is that
		// attempt's own answer rather than a refusal of the bytes.
		require.Equal(t, relayLive, got.answered.Path,
			"the silence of a closed attempt was labelled as something else")
	case <-time.After(5 * time.Second):
		t.Fatal("the held delivery never finished")
	}

	require.Empty(t, fixture.live.inbox[fixture.peer.signerID],
		"a shutdown-raced envelope reached the computation")
}

// Exhausting the bounded local counter must refuse rather than reuse an ordinal.
func TestTheOutboundOrdinalRefusesToPassTheCounterCeiling(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	session := &collectingSession{mu: sync.Mutex{}, frames: nil}
	t.Cleanup(fixture.relay.Attach(session.link()).Withdraw)

	fixture.live.mu.Lock()
	fixture.live.outbound[fixture.peer.signerID] = math.MaxInt64 - 1
	fixture.live.mu.Unlock()

	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("the last ordinal")),
		"the last ordinal the wire can carry was refused")

	err := fixture.live.Send(fixture.peer.signerID, []byte("one too many"))
	require.Error(t, err, "the ordinal wrapped past what the relay contract carries")
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Len(t, session.sent(), 1, "an envelope was sealed under an unencodable ordinal")
}

// An envelope that finds a live attempt past its own deadline by this node's
// clock ends that attempt deadline_passed, and is answered with the verdict
// the row then records, about the session the registry entry's binding names
// -- never the account the header names. It is no stream error: nothing is
// wrong with the envelope.
func TestAnEnvelopePastTheAttemptsDeadlineEndsItAndIsAnsweredFromTheRow(t *testing.T) {
	t.Parallel()

	running := &account.Attempt{State: account.AttemptStateRunning}
	fixture := newRelayFixtureWith(t, storedAttempts{row: running})
	running.AttemptID = fixture.binding.AttemptID
	running.AccountID = fixture.binding.AccountID

	worker := New(Dependencies{
		Ceremonies:   rowWritingCeremonies{row: running},
		Transactions: nil,
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	fixture.live.deadlineUnixMs = fixture.now.Add(-time.Minute).UnixMilli()

	// The header names another account than the attempt's own binding.
	header := fixture.header(1)
	header.AccountID = uuid.New()

	answer, err := worker.Deliver(t.Context(), fixture.sealed(t, header, []byte("after the deadline")))
	require.NoError(t, err)

	require.Equal(t, account.AttemptStateExpired, running.State)
	require.Equal(t, account.AttemptFailureDeadlinePassed.String(), running.ErrorCode.Val)

	require.NotNil(t, answer, "an envelope past the attempt's deadline was not answered")
	require.Equal(t, pairing.SignerFrameAnswer, answer.Kind)
	require.Equal(t, pairing.Refused(pairing.RefusalReasonAttemptFailed), answer.Answer.Verdict)
	require.Equal(t, fixture.binding.AccountID, answer.Answer.Subject.AccountID,
		"the answer named the account of the header rather than the attempt's own")
	require.Equal(t, fixture.binding.AttemptID, answer.Answer.Subject.AttemptID)

	_, live := fixture.relay.attemptFor(fixture.binding.AttemptID)
	require.False(t, live, "the attempt past its deadline is still running")
}

// A run whose native work has already finished, and is still storing its
// result, is never ended by a late envelope: past its deadline or not, the
// envelope is answered as any envelope for a finished run is, with silence,
// and no deadline_passed is recorded over the run's own success.
func TestAFinishedRunPastItsDeadlineIsNotEndedByALateEnvelope(t *testing.T) {
	t.Parallel()

	running := &account.Attempt{State: account.AttemptStateRunning}
	fixture := newRelayFixtureWith(t, storedAttempts{row: running})
	running.AttemptID = fixture.binding.AttemptID
	running.AccountID = fixture.binding.AccountID

	written := &terminalAttempts{ceremonies: nil, signings: nil}

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	// The native work finished; the registry slot is kept for its commit.
	fixture.quiesce()
	fixture.live.deadlineUnixMs = fixture.now.Add(-time.Minute).UnixMilli()

	answer, err := worker.Deliver(t.Context(), fixture.sealed(t, fixture.header(1), []byte("late")))
	require.NoError(t, err)
	require.Nil(t, answer, "a late envelope was answered about a run that finished its native work")
	require.Empty(t, written.ceremonies, "a late envelope ended a finished run")
	require.Equal(t, account.AttemptStateRunning, running.State)

	_, live := fixture.relay.attemptFor(fixture.binding.AttemptID)
	require.True(t, live, "a late envelope took the finished run's registry slot")
}

// rowWritingCeremonies writes the terminal transition into the one stored
// row, as the real service does, so the relay plane reads back what it wrote.
type rowWritingCeremonies struct {
	Ceremonies

	row *account.Attempt
}

func (c rowWritingCeremonies) Fail(
	_ context.Context, _ ids.AttemptID, state account.AttemptState, failure account.AttemptFailure,
) (bool, error) {
	c.row.State = state
	c.row.ErrorCode = null.From(failure.String())

	return true, nil
}

// The envelope's own error goes out whoever ended the attempt: it is about the
// envelope, not about the attempt, and the attempt's end is answered from its
// row on the next delivery.
func TestAnEnvelopeErrorGoesOutWhoeverEndedTheAttempt(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	written := &terminalAttempts{ceremonies: nil, signings: nil}

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: true, failing: nil},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	header := fixture.header(1)
	header.KeyEpoch = 7

	answer, err := worker.Deliver(t.Context(), fixture.sealed(t, header, []byte("another epoch")))
	require.NoError(t, err)
	require.NotNil(t, answer, "the envelope's own error was swallowed")
	require.Equal(t, pairing.ErrorInvalidEnvelope, answer.Error.Code)
	require.Len(t, written.ceremonies, 1, "the loser did not even attempt the write")
}

// A refusal whose row write FAILED emits nothing, reports the failure, and
// leaves the attempt LIVE for the next pass to run again.
//
// The frame is what the Hub acts on, so sending it over a row this signer left
// RUNNING is the one contradiction that outlives the fault: the Hub closes the
// attempt while the next announcement still finds the work due here. Saying
// nothing leaves the envelope unacknowledged — which the Hub already retries —
// and the row is still the one a re-run reads.
func TestARefusalWhoseRowCouldNotBeWrittenEmitsNothingAndLeavesTheRowLive(t *testing.T) {
	t.Parallel()

	// The durable row, as the application service holds it: still RUNNING,
	// because the write that would have moved it failed.
	running := &account.Attempt{State: account.AttemptStateRunning}
	fixture := newRelayFixtureWith(t, storedAttempts{row: running})
	running.AttemptID = fixture.binding.AttemptID

	written := &terminalAttempts{ceremonies: nil, signings: nil}
	fault := werr.Wrapf(errorz.StorageFailure, "the connection reset")

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: false, failing: fault},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	header := fixture.header(1)
	header.KeyEpoch = 7

	answer, err := worker.Deliver(t.Context(), fixture.sealed(t, header, []byte("another epoch")))
	require.ErrorIs(t, err, fault)
	require.Nil(t, answer, "a terminal code was sent over a row this signer could not move")

	// Read the row back: nothing moved it, so the attempt this signer owes
	// work on is still live as far as any later pass is concerned.
	stored, _, err := fixture.relay.adopted.Attempt(t.Context(), fixture.binding.AttemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, stored.State, "the failed write moved the row anyway")

	// The next pass: the Hub redelivers, and the envelope is HELD rather than
	// answered with a terminal code, because the row says the attempt is still
	// due here.
	redelivered, err := worker.Deliver(t.Context(),
		fixture.sealed(t, fixture.header(1), []byte("the next pass")))
	require.NoError(t, err)
	require.Nil(t, redelivered, "a redelivery for a live row was answered with a terminal code")

	// One terminal frame in total: none. Both attempts to record it failed or
	// were never made, and nothing was told to the Hub.
	require.Len(t, written.ceremonies, 1, "the write was not even attempted once")
	require.Empty(t, written.signings)
}

// The native failure wins the registry, and the local refusal that caused it
// writes nothing more.
//
// The relay plane validates an envelope against a LIVE attempt and produces
// its refusal; the native run that refusal aborts fails and its own path ends
// the attempt first; and only then does the worker half of the local refusal
// run, to find the registry empty. One attempt, one terminal row.
func TestALocalRefusalWhoseAttemptTheNativeFailureAlreadyEndedWritesNothingMore(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	written := &terminalAttempts{ceremonies: nil, signings: nil}

	worker := New(Dependencies{
		Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
		Transactions: signingFailures{into: written},
		Relay:        fixture.relay,
		Now:          func() time.Time { return fixture.now },
	})

	header := fixture.header(1)
	header.KeyEpoch = 7
	bent := fixture.sealed(t, header, []byte("another epoch"))

	// The relay plane's own refusal, about an attempt that is live right now.
	answered, err := worker.relay.deliver(t.Context(), bent)
	require.NoError(t, err)
	require.Equal(t, relayLive, answered.Path, "the refusal did not come from the live attempt")

	answer := answered.Frame
	require.Equal(t, pairing.ErrorInvalidEnvelope, answer.Error.Code)
	require.NotNil(t, answered.End, "an authenticated contradiction did not end its attempt")

	// The native failure gets there first: it aborts the attempt and records
	// the row, which is exactly what the execution path does.
	aborted := worker.relay.Abort(fixture.binding.AttemptID)
	require.NotNil(t, aborted, "the attempt was not live when the native failure ended it")

	recorded, err := worker.failNative(
		t.Context(), rowOf(aborted), account.AttemptStateNativeStateLost, account.AttemptFailureNativeStateLost,
	)
	require.NoError(t, err)
	require.True(t, recorded, "the native failure did not record the terminal transition")

	// And only now does the worker half of the local refusal run.
	require.NoError(t, worker.endAttempt(t.Context(), answered.End.attemptID, answered.End.outcome))

	// One attempt, one terminal row.
	require.Len(t, written.ceremonies, 1)
	require.Equal(t, account.AttemptStateNativeStateLost, written.ceremonies[0].state)
}

// An envelope for an attempt this process is not running is answered from the
// DURABLE ROW (relay.go, answerForUnknownAttempt) with the verdict the row
// earns, about the session the signed header names, and that answer is the
// only thing that stops the hub redelivering. The relay row of the contract
// lists ATTEMPT_FAILED only, so a run ended because the node left its vault
// version is answered attempt_failed here too. The live attempt's own rule --
// a stream error ends the attempt -- never touches it.
func TestARowDerivedAnswerIsTheVerdictTheRowEarns(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		state   account.AttemptState
		failure account.AttemptFailure
		verdict pairing.Verdict
	}{
		{
			name:    "an attempt whose deadline passed",
			state:   account.AttemptStateExpired,
			failure: account.AttemptFailureDeadlinePassed,
			verdict: pairing.Refused(pairing.RefusalReasonAttemptFailed),
		},
		{
			name:    "an attempt a restart destroyed",
			state:   account.AttemptStateNativeStateLost,
			failure: account.AttemptFailureNativeStateLost,
			verdict: pairing.Refused(pairing.RefusalReasonAttemptFailed),
		},
		{
			name:    "an attempt whose roster was untrusted",
			state:   account.AttemptStateFailed,
			failure: account.AttemptFailureRosterUntrusted,
			verdict: pairing.Refused(pairing.RefusalReasonAttemptFailed),
		},
		{
			name:    "an attempt under a vault version the node left",
			state:   account.AttemptStateFailed,
			failure: account.AttemptFailureVersionLeft,
			verdict: pairing.Refused(pairing.RefusalReasonAttemptFailed),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			row := &account.Attempt{State: tc.state, ErrorCode: null.From(tc.failure.String())}
			fixture := newUnopenedFixtureWith(t, storedAttempts{row: row}, nil)
			row.AttemptID = fixture.binding.AttemptID
			row.AccountID = fixture.binding.AccountID

			written := &terminalAttempts{ceremonies: nil, signings: nil}

			worker := New(Dependencies{
				Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
				Transactions: signingFailures{into: written},
				Relay:        fixture.relay,
				Now:          func() time.Time { return fixture.now },
			})

			answer, err := worker.Deliver(t.Context(),
				fixture.sealed(t, fixture.header(1), []byte("for an attempt that is over")))
			require.NoError(t, err)

			require.NotNil(t, answer, "the Hub was told nothing about an attempt its row calls over")
			require.Equal(t, pairing.SignerFrameAnswer, answer.Kind)
			require.Equal(t, tc.verdict, answer.Answer.Verdict)
			require.Equal(t, pairing.AnswerSubjectKindAttempt, answer.Answer.Subject.Kind)
			require.Equal(t, fixture.binding.AccountID, answer.Answer.Subject.AccountID)
			require.Equal(t, fixture.binding.AttemptID, answer.Answer.Subject.AttemptID)

			require.Empty(t, written.ceremonies, "an attempt this process never ran was written to")
		})
	}
}

// Malformed, unauthenticated input must neither name nor terminate an attempt.
// Exercise both an undecodable header and contradictory routing projections.
func TestAMalformedFrameNamesNoAttemptAndEndsNone(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		bend func(t *testing.T, fixture *relayFixture) pairing.Envelope
	}{
		{
			name: "a header that does not decode",
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				bad := fixture.sealed(t, fixture.header(1), []byte("truncated"))
				bad.HeaderCanonical = bad.HeaderCanonical[:len(bad.HeaderCanonical)/2]

				return bad
			},
		},
		{
			name: "routing fields that disagree with the signed header",
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				bent := fixture.sealed(t, fixture.header(1), []byte("relabelled"))
				bent.Sequence = 9

				return bent
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newRelayFixture(t)
			written := &terminalAttempts{ceremonies: nil, signings: nil}

			worker := New(Dependencies{
				Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
				Transactions: signingFailures{into: written},
				Relay:        fixture.relay,
				Now:          func() time.Time { return fixture.now },
			})

			refused, err := worker.Deliver(t.Context(), tc.bend(t, fixture))
			require.NoError(t, err)
			require.NotNil(t, refused, "a malformed frame was not answered at all")

			require.True(t, refused.Error.AttemptID.IsZero(),
				"a malformed frame made this signer name an attempt")
			require.Equal(t, pairing.ErrorInvalidEnvelope, refused.Error.Code)

			// The labels that let the Hub find the frame it relayed are still
			// there: what is withheld is the attempt, not the correlation.
			require.False(t, refused.Error.MessageID.IsZero())

			require.Empty(t, written.ceremonies, "a malformed frame ended an attempt")

			// And the attempt is still live: the next well-formed envelope is
			// admitted exactly as before.
			admitted, err := worker.Deliver(t.Context(),
				fixture.sealed(t, fixture.header(1), []byte("still live")))
			require.NoError(t, err)
			require.Equal(t, pairing.SignerFrameRelayAccepted, admitted.Kind)
		})
	}
}

// A frame this signer cannot AUTHENTICATE never names the attempt it claims,
// and never ends it.
//
// These three get past the shape checks — the header decodes, the projections
// beside it agree, and it names a live attempt of this process — and are still
// the work of anyone who can write bytes: a signature nobody's key produced, a
// ciphertext bent after sealing, a sender the roster does not know. Nothing
// about them is the participant's word, so an answer naming the attempt would
// be the untrusted Hub's last lever: one frame, one dead epoch.
//
// The attempt is left running and stalls to its own deadline instead, which is
// a window no peer can shorten.
func TestAFrameThisSignerCannotAuthenticateNamesNoAttempt(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		bend func(t *testing.T, fixture *relayFixture) pairing.Envelope
	}{
		{
			name: "a signature nobody's key produced",
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				env := fixture.sealed(t, fixture.header(1), []byte("forged"))
				env.SenderSignature[0] ^= 0x01

				return env
			},
		},
		{
			name: "a ciphertext bent after sealing",
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				env := fixture.sealed(t, fixture.header(1), []byte("tampered"))
				env.Ciphertext[0] ^= 0x01

				return env
			},
		},
		{
			name: "a sender this attempt never resolved",
			bend: func(t *testing.T, fixture *relayFixture) pairing.Envelope {
				t.Helper()

				stranger := newRelayParty(t)
				header := fixture.header(1)
				header.SenderSignerID = stranger.signerID.UUID()

				sealed, err := envelope.Seal(rand.Reader, header, stranger.identity,
					fixture.self.encPublic, []byte("a stranger"))
				require.NoError(t, err)

				return wireEnvelope(sealed)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newRelayFixture(t)
			written := &terminalAttempts{ceremonies: nil, signings: nil}

			worker := New(Dependencies{
				Ceremonies:   ceremonyFailures{into: written, lost: false, failing: nil},
				Transactions: signingFailures{into: written},
				Relay:        fixture.relay,
				Now:          func() time.Time { return fixture.now },
			})

			refused, err := worker.Deliver(t.Context(), tc.bend(t, fixture))
			require.NoError(t, err)
			require.NotNil(t, refused, "an unauthenticated frame was not answered at all")

			require.True(t, refused.Error.AttemptID.IsZero(),
				"a frame this signer could not authenticate named an attempt")
			require.Equal(t, pairing.ErrorInvalidEnvelope, refused.Error.Code)

			require.Empty(t, written.ceremonies, "an unauthenticated frame ended an attempt")

			// Still running: the next envelope a participant really signed is
			// admitted exactly as before.
			admitted, err := worker.Deliver(t.Context(),
				fixture.sealed(t, fixture.header(1), []byte("the real first round")))
			require.NoError(t, err)
			require.Equal(t, pairing.SignerFrameRelayAccepted, admitted.Kind)
		})
	}
}

// Real sealing is paused only to choose the competing Send interleaving.
type pausedOutboundSealer struct {
	Envelopes

	first   chan struct{}
	second  chan struct{}
	release chan struct{}
}

func (s pausedOutboundSealer) SealEnvelope(ctx context.Context, header envelope.Header,
	recipient envelope.EncryptionPublicKey, payload []byte,
) (*envelope.Envelope, error) {
	if header.Sequence == 1 {
		close(s.first)
		select {
		case <-s.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	} else {
		close(s.second)
	}

	return s.Envelopes.SealEnvelope(ctx, header, recipient, payload)
}

func assertConcurrentPairOrder(t *testing.T) {
	t.Helper()
	fixture := newRelayFixture(t)
	sealer := pausedOutboundSealer{Envelopes: fixture.live.envelopes,
		first: make(chan struct{}), second: make(chan struct{}), release: make(chan struct{})}
	fixture.live.envelopes = sealer
	session := &collectingSession{}
	t.Cleanup(fixture.relay.Attach(session.link()).Withdraw)
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	go func() { firstDone <- fixture.live.Send(fixture.peer.signerID, []byte("first")) }()
	select {
	case <-sealer.first:
	case <-time.After(time.Second):
		t.Fatal("first Send did not reach sealing")
	}
	go func() { secondDone <- fixture.live.Send(fixture.peer.signerID, []byte("second")) }()
	secondFinished := false
	select {
	case <-sealer.second:
		require.NoError(t, <-secondDone)
		secondFinished = true
	case <-time.After(50 * time.Millisecond):
	}
	close(sealer.release)
	require.NoError(t, <-firstDone)
	if !secondFinished {
		require.NoError(t, <-secondDone)
	}
	require.Len(t, session.frames, 2)
	require.Equal(t, uint64(1), session.frames[0].Envelope.Sequence, "a later Seal overtook the original")
	require.Equal(t, uint64(2), session.frames[1].Envelope.Sequence)
}

func assertCongestedPairOrder(t *testing.T) {
	t.Helper()
	fixture := newRelayFixture(t)
	session := &collectingSession{}
	accepting := false
	link := session.link()
	link.Send = func(frame pairing.SignerFrame) bool {
		if accepting {
			return session.send(frame)
		}

		return false
	}
	t.Cleanup(fixture.relay.Attach(link).Withdraw)
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("rejected first local offer")))
	accepting = true
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("later original")))
	require.NotEmpty(t, session.frames)
	require.Equal(t, uint64(1), session.frames[0].Envelope.Sequence, "a freed slot admitted the successor first")
}
