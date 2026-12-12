//nolint:testpackage // exercises the unexported relay retry selection (selectRetry, retryPass, offerRetry, newRelayAttachment).
package announcementresponder

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The manual attachment runs the production pass without a background clock;
// no payload/selection algorithm is supplied by this test fixture.
func manualRetry(t *testing.T, fixture *relayFixture) (*relayAttachment, *collectingSession, *time.Time) {
	t.Helper()
	now := time.Now()
	fixture.relay.retryNow = func() time.Time { return now }
	session := &collectingSession{}
	attached := newRelayAttachment(fixture.relay, session.link())
	fixture.relay.attachment, fixture.relay.link = attached, &attached.link
	t.Cleanup(func() { fixture.relay.Stop() })

	return attached, session, &now
}

// retrying stands in for the transport's retry strand inside a polling condition:
// it offers a pass whenever one is due, then reports whether done holds.
func retrying(attachment Attachment, done func() bool) func() bool {
	return func() bool {
		if attachment.Due() <= 0 {
			attachment.Retry()
		}

		return done()
	}
}

func TestRetryPassRecoversMissingReceiptThenStopsAfterStored(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	attached, session, now := manualRetry(t, fixture)
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("a lost stored receipt")))
	first := session.frames[0].Envelope
	*now = now.Add(time.Second)
	pass := fixture.relay.retryPass(attached)
	require.Equal(t, 1, pass.offered, "one retained original must not fill a whole pass")
	require.Equal(t, first, session.frames[1].Envelope)
	require.NoError(t, fixture.relay.Stored(t.Context(), pairing.RelayReceipt{
		MessageID: first.MessageID, AttemptID: fixture.binding.AttemptID,
	}))
	*now = now.Add(time.Second)
	require.Zero(t, fixture.relay.retryPass(attached).offered, "a new recovery opportunity resent a stored original")
	require.Len(t, session.sent(), 2)
}

func TestRetryPassCountBudgetRotatesEveryRetainedOriginal(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	attached, session, now := manualRetry(t, fixture)
	for range 20 {
		require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("many unconfirmed rounds")))
	}
	original := session.sent()
	seen := make(map[ids.MessageID]bool)
	for range 3 {
		*now = now.Add(time.Second)
		start := len(session.frames)
		pass := fixture.relay.retryPass(attached)
		require.LessOrEqual(t, pass.offered, 8)
		require.LessOrEqual(t, pass.inspected, 64)
		for _, frame := range session.frames[start:] {
			seen[frame.Envelope.MessageID] = true
		}
	}
	for _, id := range original {
		require.True(t, seen[id], "retained cursor starved an earlier round")
	}
}

func TestRetryPassInspectionBoundStillReachesLateAttempt(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	attached, session, now := manualRetry(t, fixture)
	var late *liveAttempt
	for range 71 {
		binding := fixture.binding
		binding.AttemptID = ids.AttemptID(uuid.New())
		opened, err := fixture.relay.Open(t.Context(), binding, fixture.roster, fixture.self.signerID)
		require.NoError(t, err)
		t.Cleanup(func() { opened.Quiesce(); opened.Release() })
		var ok bool
		late, ok = opened.Transport.(*liveAttempt)
		require.True(t, ok)
	}
	require.NoError(t, late.Send(fixture.peer.signerID, []byte("inserted after many empty attempts")))
	original := session.frames[0].Envelope
	*now = now.Add(time.Second)
	first := fixture.relay.retryPass(attached)
	require.Zero(t, first.offered, "pass traversed more than its work budget to reach the late attempt")
	require.Equal(t, 64, first.inspected)
	*now = now.Add(time.Second)
	require.Equal(t, 1, fixture.relay.retryPass(attached).offered, "bounded traversal never resumed")
	require.Equal(t, original, session.frames[1].Envelope)
}

func TestRetryPassLargeEnvelopeDeferralGetsNextEmptyBudgetTurn(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	attached, session, now := manualRetry(t, fixture)
	for range 4 {
		require.NoError(t, fixture.live.Send(fixture.peer.signerID, make([]byte, envelope.MaxPlaintextSize)))
	}
	original := session.sent()
	*now = now.Add(time.Second)
	first := fixture.relay.retryPass(attached)
	require.Equal(t, 3, first.offered, "valid maximum envelopes were rejected or exceeded the byte budget")
	require.LessOrEqual(t, first.wireBytes, 16*1024*1024)
	*now = now.Add(time.Second)
	fixture.relay.retryPass(attached)
	require.Equal(
		t,
		original[3],
		session.frames[7].Envelope.MessageID,
		"deferred maximum envelope lost its next empty-budget turn",
	)
}

func TestRetryAdmissionRejectsReleasedCancelledAndExpiredCandidates(t *testing.T) {
	t.Parallel()

	for _, stop := range []string{"stored", "quiesce", "abort", "release", "context", "signed expiry"} {
		t.Run(stop, func(t *testing.T) {
			t.Parallel()
			fixture := newRelayFixture(t)
			attached, session, now := manualRetry(t, fixture)
			require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("selected before lifecycle changed")))
			*now = now.Add(time.Second)
			selected, found := fixture.relay.selectRetry(attached)
			require.True(t, found)
			switch stop {
			case "stored":
				fixture.live.stored(selected.retained.envelope.MessageID)
			case "quiesce":
				fixture.live.close()
			case "abort":
				fixture.relay.Abort(fixture.binding.AttemptID)
			case "release":
				fixture.release()
			case "context":
				fixture.live.cancel()
			case "signed expiry":
				fixture.live.extend(fixture.binding.ExpiresAtUnixMs + 60_000)
				fixture.live.now = func() time.Time { return time.UnixMilli(fixture.binding.ExpiresAtUnixMs) }
			default:
				t.Fatal("unknown lifecycle control")
			}
			offer := fixture.relay.offerRetry(attached, selected, 16*1024*1024)
			if stop == "quiesce" {
				// The native run ending is not a reason to stop: the Hub has not
				// confirmed the envelope, and the peers still wait for it.
				require.True(t, offer.offered, "a finished run dropped an envelope the Hub never confirmed")
				require.Len(t, session.sent(), 2)

				return
			}
			require.False(t, offer.offered, "a snapshot revived work at final send admission")
			require.Len(t, session.sent(), 1)
		})
	}
}

func TestRetryAttachmentReplacementKeepsCadenceAndLateDetachOwnership(t *testing.T) {
	t.Parallel()

	// The retry cadence runs on the registry's clock, which is the wall clock here.
	// On the real one, twenty sealed sends on a loaded runner can outlast the 500 ms
	// cadence, and the replacement's own attach then makes the pass the test says it
	// must not. On the bubble's clock no time passes between the attach and the check.
	synctest.Test(t, func(t *testing.T) {
		fixture := newRelayFixture(t)
		first := &collectingSession{}
		detachFirst := fixture.relay.Attach(first.link())
		for range 20 {
			require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("survives session replacement")))
		}
		second := &collectingSession{}
		detachSecond := fixture.relay.Attach(second.link())
		defer detachSecond.Withdraw()
		detachFirst.Withdraw()
		require.Empty(t, second.sent(), "replacement bypassed the remaining retry cadence")
		require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("fresh send behind held originals")))
		require.Eventually(t, retrying(detachSecond, func() bool { return len(second.sent()) >= 21 }),
			3*time.Second, time.Millisecond, "late old detach cleared the new attachment")
		second.mu.Lock()
		frames := append([]pairing.SignerFrame(nil), second.frames[:21]...)
		second.mu.Unlock()
		for i, frame := range frames {
			require.Equal(
				t,
				uint64(i+1),
				frame.Envelope.Sequence,
				"bounded replay or fresh Send crossed its predecessor",
			)
			if i < 20 {
				require.Equal(t, first.frames[i].Envelope, frame.Envelope, "replay changed the sealed original")
			}
		}
		fixture.relay.Stop()
		detachSecond.Withdraw()
		third := &collectingSession{}
		detachThird := fixture.relay.Attach(third.link())
		detachThird.Withdraw()
		require.Empty(t, third.sent(), "stopped registry attached another scheduler")
	})
}

func TestRetryWrongReceiptsAndRepeatedPassRequestsDoNotAmplify(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	attached, session, now := manualRetry(t, fixture)
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("only my receipt releases me")))
	receipt := pairing.RelayReceipt{MessageID: session.sent()[0], AttemptID: ids.AttemptID(uuid.New())}
	require.NoError(t, fixture.relay.Stored(t.Context(), receipt))
	*now = now.Add(time.Second)
	require.Equal(t, 1, fixture.relay.retryPass(attached).offered)
	for range 100 {
		require.Zero(t, fixture.relay.retryPass(attached).offered)
	}
	require.Len(t, session.sent(), 2, "requests inside the cadence multiplied identical ciphertext")
}

func TestRecoveredMissingOrdinalReachesRecipientExactlyOnce(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	attached, session, now := manualRetry(t, fixture)
	receiver := NewRelay(realEnvelopes{party: fixture.peer}, storedAttempts{}, func() time.Time { return fixture.now })
	opened, err := receiver.Open(t.Context(), fixture.binding, pairing.Roster{
		fixture.self.signerID: {IdentityPublicKey: fixture.self.public, EncryptionPublicKey: fixture.self.encPublic},
	}, fixture.peer.signerID)
	require.NoError(t, err)
	t.Cleanup(func() { opened.Quiesce(); opened.Release() })
	worker := New(Dependencies{Relay: receiver, Now: func() time.Time { return fixture.now }})
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("missing lower ordinal")))
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("later ordinal")))
	first, second := *session.frames[0].Envelope, *session.frames[1].Envelope
	answer, err := worker.Deliver(t.Context(), second)
	require.NoError(t, err)
	require.Nil(t, answer, "recipient acknowledged a sequence hole")
	require.NoError(t, fixture.relay.Stored(t.Context(), pairing.RelayReceipt{
		MessageID: second.MessageID, AttemptID: second.AttemptID,
	}))
	*now = now.Add(time.Second)
	require.Equal(t, 1, fixture.relay.retryPass(attached).offered)
	recovered := *session.frames[2].Envelope
	require.Equal(t, first, recovered)
	for _, delivery := range []pairing.Envelope{recovered, second, recovered, second} {
		answer, err = worker.Deliver(t.Context(), delivery)
		require.NoError(t, err)
		require.Equal(t, pairing.SignerFrameRelayAccepted, answer.Kind)
	}
	for _, want := range []string{"missing lower ordinal", "later ordinal"} {
		payload, receiveErr := opened.Transport.Receive(fixture.self.signerID)
		require.NoError(t, receiveErr)
		require.Equal(t, want, string(payload))
	}
	live, found := receiver.attemptFor(fixture.binding.AttemptID)
	require.True(t, found)
	require.Empty(t, live.inbox[fixture.self.signerID], "duplicates reached the native inbox again")
}

func TestRetryNaturalLeaseCancellationExcludesAnOtherwiseOpenAttempt(t *testing.T) {
	t.Parallel()

	// The lease timer and the retry clock run on the bubble's fake clock, so
	// the lease cannot lapse while the first frame is still being sealed.
	synctest.Test(t, func(t *testing.T) {
		fixture := newUnopenedFixture(t, storedAttempts{})
		fixture.binding.ExpiresAtUnixMs = fixture.now.Add(25 * time.Millisecond).UnixMilli()
		fixture.open(t)
		attached, session, now := manualRetry(t, fixture)
		require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("ends at the actual lease timer")))
		require.Len(t, session.sent(), 1, "the live attempt did not offer its first frame")
		require.NoError(t, fixture.live.ctx.Err(), "the lease ended before the clock advanced")

		time.Sleep(25 * time.Millisecond)
		synctest.Wait()
		require.Error(t, fixture.live.ctx.Err(), "the lease timer never canceled the attempt")
		require.False(t, fixture.live.isClosed(), "test must reach ctx cancellation before lifecycle close")
		*now = now.Add(time.Second)
		require.Zero(t, fixture.relay.retryPass(attached).offered)
		require.Len(t, session.sent(), 1)
	})
}

func TestRetryTraversalSurvivesReceiptRemovalAndNewAttempts(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	attached, session, now := manualRetry(t, fixture)
	attempts := make([]*liveAttempt, 1, 3)
	attempts[0] = fixture.live
	for range 2 {
		binding := fixture.binding
		binding.AttemptID = ids.AttemptID(uuid.New())
		opened, err := fixture.relay.Open(t.Context(), binding, fixture.roster, fixture.self.signerID)
		require.NoError(t, err)
		t.Cleanup(func() { opened.Quiesce(); opened.Release() })
		attempt, ok := opened.Transport.(*liveAttempt)
		require.True(t, ok)
		attempts = append(attempts, attempt)
	}
	for _, attempt := range attempts {
		for range 12 {
			require.NoError(t, attempt.Send(fixture.peer.signerID, []byte("fair retained traversal")))
		}
	}
	originals := append([]ids.MessageID(nil), session.sent()...)
	seen := make(map[ids.MessageID]bool)
	for passIndex := range 6 {
		*now = now.Add(time.Second)
		start := len(session.frames)
		pass := fixture.relay.retryPass(attached)
		require.LessOrEqual(t, pass.offered, 8)
		require.LessOrEqual(t, pass.inspected, 64)
		for _, frame := range session.frames[start:] {
			seen[frame.Envelope.MessageID] = true
		}
		if passIndex == 0 {
			for _, frame := range session.frames[start:] {
				require.NoError(t, fixture.relay.Stored(t.Context(), pairing.RelayReceipt{
					MessageID: frame.Envelope.MessageID, AttemptID: frame.Envelope.AttemptID,
				}))
			}
			binding := fixture.binding
			binding.AttemptID = ids.AttemptID(uuid.New())
			opened, err := fixture.relay.Open(t.Context(), binding, fixture.roster, fixture.self.signerID)
			require.NoError(t, err)
			t.Cleanup(func() { opened.Quiesce(); opened.Release() })
			require.NoError(
				t,
				opened.Transport.Send(fixture.peer.signerID, []byte("new attempt enters existing rotation")),
			)
			originals = append(originals, session.sent()[len(session.sent())-1])
		}
	}
	for _, id := range originals {
		require.True(t, seen[id], "insertion/removal starved a retained original")
	}
}

func TestRetryTraversalReachesAnotherRecipientUnderContinuedInsertion(t *testing.T) {
	t.Parallel()
	fixture := newUnopenedFixture(t, storedAttempts{row: nil})
	other := newRelayParty(t)
	fixture.roster[other.signerID] = pairing.Peer{
		IdentityPublicKey: other.public, EncryptionPublicKey: other.encPublic,
	}
	fixture.open(t)
	attached, session, now := manualRetry(t, fixture)
	for range 12 {
		require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("busy recipient")))
	}
	require.NoError(t, fixture.live.Send(other.signerID, []byte("waiting recipient")))
	waiting := session.sent()[12]
	seen := false
	for range 4 {
		require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("continued insertion")))
		start := len(session.frames)
		*now = now.Add(time.Second)
		pass := fixture.relay.retryPass(attached)
		require.LessOrEqual(t, pass.offered, 8)
		require.LessOrEqual(t, pass.inspected, 64)
		for _, frame := range session.frames[start:] {
			if frame.Envelope.MessageID == waiting {
				seen = true
			}
			fixture.live.stored(frame.Envelope.MessageID)
		}
	}
	require.True(t, seen, "continued insertion for one recipient starved the earlier original for another")
}

// The retained envelopes and the retry cadence are advisory in-memory state: a
// restarted process holds none of them, because the attempts they belong to cannot
// survive a restart either (they are reported lost at boot), so a new relay has
// nothing to offer and its first pass is due at once.
func TestARestartedRelayHoldsNoRetainedEnvelopeToOffer(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	first := &collectingSession{}
	firstAttachment := fixture.relay.Attach(first.link())
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("retained until the Hub confirms it")))
	require.Len(t, first.sent(), 1)
	firstAttachment.Withdraw()
	fixture.relay.Stop()

	restarted := NewRelay(fixture.relay.envelopes, fixture.relay.adopted, time.Now)
	t.Cleanup(restarted.Stop)
	again := &collectingSession{}
	attachment := restarted.Attach(again.link())
	t.Cleanup(attachment.Withdraw)
	later := time.Now().Add(time.Hour)
	restarted.retryNow = func() time.Time { return later }
	require.LessOrEqual(t, attachment.Due(), time.Duration(0), "the cadence did not come due")
	attachment.Retry()

	require.Empty(t, again.sent(), "a restarted relay offered an envelope it never held")
}

// An attachment that is not the published one has nothing to offer, so the retry
// strand outliving its withdrawn session waits a whole interval and never spins.
func TestAWithdrawnAttachmentWaitsAnIntervalAndOffersNothing(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	session := &collectingSession{}
	attachment := fixture.relay.Attach(session.link())
	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("held")))
	sent := len(session.sent())
	attachment.Withdraw()
	later := time.Now().Add(time.Hour)
	fixture.relay.retryNow = func() time.Time { return later }

	require.Equal(t, relayRetryInterval, attachment.Due(), "a withdrawn attachment came due")
	attachment.Retry()
	require.Len(t, session.sent(), sent, "a withdrawn attachment offered an envelope")
}

// finishedRun is a run that ended with an envelope its session never took.
type finishedRun struct {
	attached *relayAttachment
	session  *collectingSession
	// accepting makes the session take frames from now on.
	accepting *bool
	now       *time.Time
}

// finishedWithUnofferedEnvelope is the loss this file's retry tests guard
// against: the session cannot take the last envelope of the run when it is sent,
// the native run ends right after, and nothing is left running to offer it
// again.
func finishedWithUnofferedEnvelope(t *testing.T, fixture *relayFixture) finishedRun {
	t.Helper()

	attached, session, now := manualRetry(t, fixture)
	accepting := false
	attached.link.Send = func(frame pairing.SignerFrame) bool {
		return accepting && session.send(frame)
	}

	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("the last envelope of the run")))
	require.Empty(t, session.sent(), "the session was meant to refuse the first offer")

	fixture.quiesce()
	fixture.release()

	return finishedRun{attached: attached, session: session, accepting: &accepting, now: now}
}

func TestAnEnvelopeTheHubNeverConfirmedIsOfferedAfterTheRunFinishes(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	run := finishedWithUnofferedEnvelope(t, fixture)
	attached, session, now := run.attached, run.session, run.now

	*run.accepting = true
	*now = now.Add(time.Second)
	require.Equal(t, 1, fixture.relay.retryPass(attached).offered,
		"the envelope was lost with the run that sent it")

	offered := session.sent()
	require.Len(t, offered, 1)

	// Without a confirmation the offer repeats on the cadence, as it does for a
	// running attempt.
	*now = now.Add(time.Second)
	require.Equal(t, 1, fixture.relay.retryPass(attached).offered)

	require.NoError(t, fixture.relay.Stored(t.Context(), pairing.RelayReceipt{
		MessageID: offered[0], AttemptID: fixture.binding.AttemptID,
	}))
	*now = now.Add(time.Second)
	require.Zero(t, fixture.relay.retryPass(attached).offered, "a confirmed envelope was offered again")
	require.Empty(t, fixture.relay.lingering, "a finished attempt outlived its last confirmation")
	require.Len(t, session.sent(), 2)
}

func TestAFinishedRunsEnvelopeReachesTheNextSession(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	run := finishedWithUnofferedEnvelope(t, fixture)
	session, now := run.session, run.now
	run.attached.Withdraw()

	// Attaching makes the recovery pass itself.
	*now = now.Add(time.Second)

	next := &collectingSession{}
	detachment := fixture.relay.Attach(next.link())
	t.Cleanup(detachment.Withdraw)

	require.Len(t, next.sent(), 1, "a reconnect did not carry the finished run's envelope")
	require.Empty(t, session.sent())
}

func TestAFinishedRunsEnvelopeIsDroppedWhenItsLeaseTermEnds(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	run := finishedWithUnofferedEnvelope(t, fixture)
	attached, session, now := run.attached, run.session, run.now

	*run.accepting = true
	*now = now.Add(time.Second)
	fixture.live.now = func() time.Time { return time.UnixMilli(fixture.binding.ExpiresAtUnixMs) }

	require.Zero(t, fixture.relay.retryPass(attached).offered, "an envelope was offered after its lease term")
	require.Empty(t, session.sent())
	require.Empty(t, fixture.relay.lingering, "an attempt past its lease term stayed in the rotation")
}

func TestAnAbortedOrStoppedRelayOffersNothingForAFinishedRun(t *testing.T) {
	t.Parallel()

	for _, end := range []string{"abort", "shutdown"} {
		t.Run(end, func(t *testing.T) {
			t.Parallel()

			fixture := newRelayFixture(t)
			run := finishedWithUnofferedEnvelope(t, fixture)
			attached, session, now := run.attached, run.session, run.now

			switch end {
			case "abort":
				require.Nil(t, fixture.relay.Abort(fixture.binding.AttemptID), "the attempt was no longer running")
			case "shutdown":
				require.Empty(t, fixture.relay.AbortNativeAttempts())
			default:
				t.Fatal("unknown way to end the relay")
			}

			*run.accepting = true
			*now = now.Add(time.Second)
			require.Zero(t, fixture.relay.retryPass(attached).offered)
			require.Empty(t, session.sent())
			require.Empty(t, fixture.relay.lingering)
		})
	}
}

func TestARunWhoseEnvelopesAreAllConfirmedLeavesNothingBehind(t *testing.T) {
	t.Parallel()

	fixture := newRelayFixture(t)
	session := &collectingSession{}
	t.Cleanup(fixture.relay.Attach(session.link()).Withdraw)

	require.NoError(t, fixture.live.Send(fixture.peer.signerID, []byte("confirmed at once")))
	require.NoError(t, fixture.relay.Stored(t.Context(), pairing.RelayReceipt{
		MessageID: session.sent()[0], AttemptID: fixture.binding.AttemptID,
	}))

	fixture.quiesce()
	fixture.release()

	require.Empty(t, fixture.relay.lingering)
	require.Nil(t, fixture.relay.retryCursor, "a finished, confirmed attempt stayed in the retry rotation")
}
