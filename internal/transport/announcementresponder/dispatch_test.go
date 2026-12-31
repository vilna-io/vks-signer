package announcementresponder_test

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

func controlFrame(class pairing.ControlClass, attempt ids.AttemptID) pairing.HubFrame {
	return pairing.HubFrame{
		Kind:    pairing.HubFrameControl,
		Control: &pairing.Control{Class: class, AttemptID: attempt},
	}
}

func envelopeFrame(sequence uint64) pairing.HubFrame {
	return pairing.HubFrame{
		Kind: pairing.HubFrameEnvelope,
		Envelope: &pairing.Envelope{
			MessageID: ids.MessageID(uuid.New()),
			Sequence:  sequence,
		},
	}
}

// The reader never blocks on business work. With
// both control strands stuck inside a reaction, the reader must still be
// reading -- proved by a relay frame that arrives afterwards and is delivered.
func TestTheReaderKeepsReadingWhileEveryControlStrandIsBusy(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()

		envelope := pairing.Envelope{MessageID: ids.MessageID(uuid.New()), Sequence: 1}
		delivered := self.relayDeliveries(t, envelope, nil)
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// Two announcements occupy both strands.
		stream.push(t, controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New())))
		stream.push(t, controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New())))

		synctest.Wait()
		require.Len(t, self.controls.announced(), 2, "the control strands never picked their work up")

		stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &envelope})

		takeSettled(t, delivered, "the envelope was never delivered")

		close(self.controls.block)
	})
}

// The control plane runs two strands, and the
// number is a property a test has to hold: with one strand, a single slow
// reaction stalls every other announcement behind it, and nothing about a
// passing lifecycle test would say so.
func TestTwoControlStrandsWorkConcurrently(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// Two announcements, neither of which can finish: both strands have to be
		// inside a reaction at the same time for both to be seen.
		stream.push(t, controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New())))
		stream.push(t, controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New())))

		synctest.Wait()
		require.Len(t, self.controls.announced(), 2, "only %d announcement(s) were being worked at once",
			len(self.controls.announced()))

		close(self.controls.block)
	})
}

// The relay lane is ordered and single-stranded: a signer that delivered
// envelopes out of order would break the per-attempt sequence the protocol
// rests on.
func TestTheRelayLaneDeliversInOrder(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const count = 6

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()

		// The lane is single-stranded, so the order the strand hands the envelopes
		// to the mock is the order it read them: one channel, captured per call.
		delivered := make(chan pairing.Envelope, count)
		self.mpc.EXPECT().Deliver(mock.Anything, mock.Anything).
			Run(func(_ context.Context, envelope pairing.Envelope) { delivered <- envelope }).
			Return(nil, nil).Times(count)
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		for sequence := range uint64(count) {
			stream.push(t, envelopeFrame(sequence))
		}

		for index := range count {
			envelope := takeSettled(t, delivered, "the envelope was never delivered")
			require.Equal(t, uint64(index), envelope.Sequence, "the relay lane delivered out of order")
		}
	})
}

// A saturated relay lane is left unacknowledged rather than blocking the
// reader; the Hub redelivers while the attempt is inside its deadline. The
// session keeps running throughout: repeated saturation alone never ends an
// attempt or a session.
func TestASaturatedRelayLaneNeitherBlocksNorEndsTheSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			c.MPCQueueCapacity = 1
		})
		self.pairings.appear()

		// The strand holds one while the reaction will not return; the lane holds
		// one; the rest are refused. Releasing the strand drains the held one and
		// then the queued one — exactly two deliveries, pinned.
		//
		// entered reports the strand being INSIDE the first delivery. The queue's
		// capacity is one, so the seven pushes below count on the strand having
		// popped envelope 0 already: pushed before that, they would be refused for
		// the lane's own good reason and the .Times(2) pin would fail a correct
		// runtime. Waiting for the entry makes that order established rather than
		// schedule-dependent.
		release := make(chan struct{})
		entered := make(chan struct{}, 1)
		delivered := make(chan pairing.Envelope, 2)
		self.mpc.EXPECT().Deliver(mock.Anything, mock.Anything).
			Run(func(ctx context.Context, envelope pairing.Envelope) {
				entered <- struct{}{}

				select {
				case <-release:
				case <-ctx.Done():
				}

				delivered <- envelope
			}).
			Return(nil, nil).Times(2)
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, envelopeFrame(0))
		takeSettled(t, entered, "the strand never picked the first envelope up")

		for sequence := range uint64(7) {
			stream.push(t, envelopeFrame(sequence+1))
		}

		// push only enqueues: the frames sit in the stream's buffer until the
		// session's one reader gets to them. Releasing the strand while the burst
		// is still being routed would let it finish the held envelope and drain
		// the lane before the reader has refused the rest, and a late envelope
		// could then find an empty lane and be admitted; that third Deliver is
		// what a correct runtime produces and what the .Times(2) pin rejects.
		//
		// The reader reads frames FIFO and routes each one before reading the
		// next, so a control whose reaction has run proves that every frame read
		// before it was already routed. That is what the sentinel buys: once its
		// announcement has reached the double, the burst's refusals have happened,
		// the lane holds exactly one, and the release below can produce exactly
		// the two pinned deliveries. The control lane keeps its normative capacity
		// and nothing else is announced in this test, so the sentinel is admitted
		// and is the only control the double records.
		stream.push(t, controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New())))
		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the sentinel control never reached the worker seam")

		// The strand holds one, the lane holds one, the rest are refused. What
		// matters is that the session survived every refusal.
		require.Never(t, func() bool { return dialer.callCount() > 1 }, 20*tick, tick,
			"a saturated relay lane ended the session")
		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())

		close(release)
		takeSettled(t, delivered, "the envelope was never delivered")
		takeSettled(t, delivered, "the envelope was never delivered")
	})
}

// A control the lane cannot admit is answered with the retryable overload
// error and nothing is mutated locally: the Hub's next reconciliation is the
// retry. The answer has to reach the wire, which
// is what this test adds over the queue's own unit test.
func TestAnOverloadedControlLaneAnswersOnTheWire(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			c.ControlQueueCapacity = 1
		})
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		for range 8 {
			stream.push(t, controlFrame(pairing.ControlSigningAttempt, ids.AttemptID(uuid.New())))
		}

		requireSettled(t, func() bool {
			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameError && frame.Error.Code == pairing.ErrorControlOverload {
					return true
				}
			}

			return false
		}, "a refused control was never answered on the wire")

		close(self.controls.block)
	})
}

// Every announcement reaches the worker seam with its own class and its
// correlation values intact: the runtime routes, it does not interpret.
func TestEveryControlClassReachesTheWorkerSeam(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		classes := pairing.ControlClassValues()
		for _, class := range classes {
			stream.push(t, controlFrame(class, ids.AttemptID(uuid.New())))
		}

		synctest.Wait()
		require.Len(t, self.controls.announced(), len(classes), "not every announcement arrived")

		seen := make(map[pairing.ControlClass]bool, len(classes))
		for _, control := range self.controls.announced() {
			seen[control.Class] = true
		}

		for _, class := range classes {
			require.True(t, seen[class], "class %s never reached the worker seam", class)
		}
	})
}

// This signer beats on its own timer. A Hub that never hears from a live
// signer cannot tell it apart from one that died.
func TestTheSessionBeatsOnItsOwnTimer(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		time.Sleep(2 * self.config.HeartbeatInterval)

		requireSettled(t, func() bool {
			beats := 0

			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameHeartbeat {
					require.Equal(t, hello.SessionGeneration, frame.Heartbeat.SessionGeneration)
					require.Equal(t, self.identity.meta.SignerID, frame.Heartbeat.SignerID)

					beats++
				}
			}

			return beats >= 2
		}, "the session did not beat")
	})
}

// An undecodable relay envelope terminates its named attempt, not the session.
// The refusal must retain that correlation so the peer can stop redelivery.
func TestAnUndecodableEnvelopeIsRefusedByAttemptAndTheSessionLives(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		attempt := ids.AttemptID(uuid.New())
		account := ids.AccountID(uuid.New())

		stream.failNextRead(pairing.HubFrame{
			Kind:     pairing.HubFrameEnvelope,
			Envelope: &pairing.Envelope{AttemptID: attempt, AccountID: account, KeyEpoch: 4},
		}, werr.Wrapf(pairing.ErrUndecodableFrame, "decoding message_id"))

		requireSettled(t, func() bool {
			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameError && frame.Error.Code == pairing.ErrorInvalidEnvelope {
					require.Equal(t, attempt, frame.Error.AttemptID)
					require.Equal(t, account, frame.Error.AccountID)

					// The epoch is NOT carried: this frame's signed header was
					// never read, so the epoch beside it is a routing label like
					// the others — and epoch zero is a real epoch, so a present
					// value here would be a claim with no basis.
					require.Nil(t, frame.Error.KeyEpoch,
						"a frame this signer could not read was reported as naming an epoch")

					require.Equal(t, self.identity.meta.SignerID, frame.Error.SignerID,
						"the session did not stamp its own identity on the refusal it built")
					require.NotZero(t, frame.Error.SessionGeneration,
						"the refusal names no session generation")

					return true
				}
			}

			return false
		}, "an undecodable envelope was not refused by attempt")

		require.Never(t, func() bool { return dialer.callCount() > 1 }, 20*tick, tick,
			"an undecodable envelope ended the session")
		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
	})
}

// Conflicting bytes under one semantic key terminate the named attempt while
// leaving the session available for unrelated work.
func TestConflictingBytesUnderOneControlKeyAreRefused(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		// No re-announcement here coalesces, so no extension is legitimate: a refusal
		// leaves the attempt's lease where it was.
		extended := make(chan struct{}, 1)
		self.anyExtension.Unset()
		self.mpc.EXPECT().ExtendLease(mock.Anything, mock.Anything, mock.Anything).
			Run(func(context.Context, ids.AttemptID, int64) {
				select {
				case extended <- struct{}{}:
				default:
				}
			}).
			Return(nil).Maybe()

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		attempt := ids.AttemptID(uuid.New())
		accountID := ids.AccountID(uuid.New())

		// An ACCOUNT MANIFEST announcement, because it is the one control class the
		// relay contract gives an account id and a key epoch of its own: the refusal
		// below is checked for both, and a class that declares neither could not
		// tell a correlation that was dropped from one that was never there.
		first := controlFrame(pairing.ControlAccountManifest, attempt)
		first.Control.AccountID = accountID
		first.Control.KeyEpoch = 9
		first.Control.Canonical = []byte("the manifest this attempt was announced with")
		stream.push(t, first)

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the first announcement never reached the worker seam")

		// One byte of the artifact, under the same Hub-minted attempt.
		drifted := controlFrame(pairing.ControlAccountManifest, attempt)
		drifted.Control.AccountID = accountID
		drifted.Control.KeyEpoch = 9
		drifted.Control.Canonical = []byte("the manifest this attempt was announced witH")
		stream.push(t, drifted)

		requireSettled(t, func() bool {
			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameError && frame.Error.Code == pairing.ErrorStaleAttempt {
					require.Equal(t, attempt, frame.Error.AttemptID)
					require.Equal(t, accountID, frame.Error.AccountID)
					require.Equal(t, self.identity.meta.SignerID, frame.Error.SignerID,
						"the session did not stamp its own identity on the refusal it built")
					require.NotZero(t, frame.Error.SessionGeneration,
						"the refusal names no session generation")

					// This class DOES name its epoch on the wire, so a refusal
					// about one carries it: absent here would be this signer
					// reporting that it read nothing about an epoch it did read.
					require.NotNil(t, frame.Error.KeyEpoch,
						"a refusal about a control this signer read named no epoch")
					require.Equal(t, uint64(9), *frame.Error.KeyEpoch)

					return true
				}
			}

			return false
		}, "conflicting announcements were accepted silently")

		require.Len(t, self.controls.announced(), 1, "the contradiction was worked as if it were an update")
		require.Never(t, func() bool { return len(extended) > 0 }, 20*tick, tick,
			"a conflicting announcement extended the attempt's lease")
		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())

		close(self.controls.block)
	})
}

// The mirror of the test above, on a class that declares NO correlation of its
// own.
//
// A signing-attempt frame carries an attempt id and an intent, and nothing
// about an account or a key epoch — the relay contract gives those two fields to
// the account-manifest announcement alone. A refusal built before any artifact
// has been read must therefore say nothing about an epoch: a present zero
// would be this signer claiming the first key epoch of an account it read
// nothing about, and epoch zero is a real epoch.
func TestARefusalAboutAControlThatDeclaresNoEpochLeavesItAbsent(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		attempt := ids.AttemptID(uuid.New())

		first := controlFrame(pairing.ControlSigningAttempt, attempt)
		first.Control.Canonical = []byte("the intent this attempt was announced with")
		stream.push(t, first)

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the first announcement never reached the worker seam")

		drifted := controlFrame(pairing.ControlSigningAttempt, attempt)
		drifted.Control.Canonical = []byte("the intent this attempt was announced witH")
		stream.push(t, drifted)

		requireSettled(t, func() bool {
			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameError && frame.Error.Code == pairing.ErrorStaleAttempt {
					require.Equal(t, attempt, frame.Error.AttemptID,
						"the refusal names another attempt than the one it is about")
					require.Nil(t, frame.Error.KeyEpoch,
						"a refusal about a frame that declares no epoch claimed one anyway")

					return true
				}
			}

			return false
		}, "conflicting announcements were accepted silently")
	})
}

// An exact repeat of an announcement a strand is STILL WORKING must not start
// a second reaction. The key is held from the moment it is taken until the
// reaction returns, which is what stops one announcement being worked twice.
func TestARepeatOfAnInFlightAnnouncementIsNotWorkedTwice(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		announcement := controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New()))
		stream.push(t, announcement)

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the announcement never reached the worker seam")

		// The strand is inside the reaction. The same bytes again must add nothing.
		stream.push(t, announcement)
		stream.push(t, announcement)

		require.Never(t, func() bool { return len(self.controls.announced()) > 1 },
			20*tick, tick, "an in-flight announcement was worked a second time")

		close(self.controls.block)
	})
}

// The key is held only while the reaction runs. A re-announcement AFTER a
// completed reaction is ordinary — the Hub re-announces whatever is still due
// on every reconciliation pass — so a key that stayed held would refuse its
// own resource for the rest of the session.
func TestARepeatIsWorkedAgainOnceTheReactionHasFinished(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		announcement := controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New()))

		stream.push(t, announcement)
		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the first announcement was never worked")

		// The reaction is recorded when it starts, and its key is released only after
		// it returns, so a repeat pushed right after the record could still find the
		// key held and coalesce with the first. Once the bubble settled the reaction
		// has returned: what the test pins is that the key is released at all, which
		// a key held forever would fail.
		stream.push(t, announcement)

		synctest.Wait()
		require.Len(t, self.controls.announced(), 2,
			"a re-announcement after a completed reaction was refused forever")
	})
}

// The Hub restamps starts_at on every reconciliation pass and extends a
// deadline as an attempt makes progress. Its own re-announcement of a control
// this signer is still working must therefore be silent: no second reaction,
// and above all no answer — an attempt-terminal STALE_ATTEMPT here would have
// the Hub killing its own live DKG on its own tick.
func TestARestampedReAnnouncementOfAnInFlightControlIsSilent(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		attempt := ids.AttemptID(uuid.New())

		first := controlFrame(pairing.ControlAccountManifest, attempt)
		first.Control.StartsAtUnixMs = 10
		first.Control.DeadlineUnixMs = 1000
		stream.push(t, first)

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the announcement never reached the worker seam")

		// The strand is inside the reaction. The Hub reconciles again.
		restamped := controlFrame(pairing.ControlAccountManifest, attempt)
		restamped.Control.StartsAtUnixMs = 500
		restamped.Control.DeadlineUnixMs = 9000
		stream.push(t, restamped)

		// No second reaction, and — the half that matters — nothing on the wire.
		require.Never(t, func() bool {
			if len(self.controls.announced()) > 1 {
				return true
			}

			for _, frame := range stream.written() {
				if frame.Kind == pairing.SignerFrameError {
					return true
				}
			}

			return false
		}, 20*tick, tick, "the Hub's own reconciliation was answered with an error")

		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())

		close(self.controls.block)
	})
}

// Coalescing an in-flight announcement must still renew the attempt's lease,
// even though the occupied control strand does not call Announce again.
func TestARestampedReAnnouncementOfAnInFlightControlExtendsTheLease(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.controls.block = make(chan struct{})
		self.pairings.appear()
		self.expectMaybeSessions(t)
		extended := self.leaseExtensions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		attempt := ids.AttemptID(uuid.New())

		first := controlFrame(pairing.ControlAccountManifest, attempt)
		first.Control.DeadlineUnixMs = 1000
		stream.push(t, first)

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the announcement never reached the worker seam")

		// The strand is inside the reaction, exactly as the sibling test's is.
		// The Hub reconciles again with a later deadline.
		restamped := controlFrame(pairing.ControlAccountManifest, attempt)
		restamped.Control.DeadlineUnixMs = 9000
		stream.push(t, restamped)

		call := takeSettled(t, extended, "the coalesced re-announcement never reached ExtendLease")
		require.Equal(t, attempt, call.attemptID, "the extension named another attempt")
		require.Equal(t, int64(9000), call.announcedUnixMs,
			"the extension did not carry the restamped deadline the lane just adopted")

		// No second reaction: the property the sibling test pins is still true
		// here.
		require.Never(t, func() bool { return len(self.controls.announced()) > 1 },
			20*tick, tick, "an in-flight announcement was worked a second time")

		close(self.controls.block)
	})
}

// A control whose payload did not decode must never reach the worker layer.
// It carries fields this signer could not read, and handing it on would make
// every RUNTIME.2 reaction responsible for re-deciding what the adapter
// already refused.
func TestAnUndecodableControlNeverReachesTheWorkerSeam(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// The shape the adapter produces: the class survived, the payload did not.
		stream.failNextRead(pairing.HubFrame{
			Kind: pairing.HubFrameControl,
			Control: &pairing.Control{
				Class:     pairing.ControlAccountManifest,
				AttemptID: ids.AttemptID(uuid.New()),
				AccountID: ids.AccountID(uuid.New()),
			},
		}, werr.Wrapf(pairing.ErrUndecodableFrame, "decoding account_id"))

		require.Never(t, func() bool { return len(self.controls.announced()) > 0 },
			20*tick, tick, "an undecodable control was handed to a strand")

		// It is dropped, not answered: the closed V1 vocabulary has no
		// attempt- or resource-scoped code for a malformed announcement.
		for _, frame := range stream.written() {
			require.NotEqual(t, pairing.SignerFrameError, frame.Kind,
				"a malformed control was answered with a code the contract does not have for it")
		}

		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
	})
}

// A malformed identifier in a known relay-receipt frame is dropped without
// ending the process or destroying its unrelated live attempts.
func TestAnUndecodableRelayReceiptLeavesTheSessionAlive(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// The shape the adapter produces: the class survived, the payload did not.
		stream.failNextRead(pairing.HubFrame{
			Kind:        pairing.HubFrameRelayStored,
			RelayStored: &pairing.RelayReceipt{AttemptID: ids.AttemptID(uuid.New())},
		}, werr.Wrapf(pairing.ErrUndecodableFrame, "decoding message_id"))

		require.Never(t, func() bool { return self.supervisor.Status() != announcementresponder.StatusConnected },
			20*tick, tick, "one malformed receipt ended the session")

		require.NoError(t, self.stop(t))
	})
}

// A hub's ceremony_abort goes to the relay and nowhere else: the MPC lane
// hands it to the relay once, as the hub sent it, no other strand of the
// session is handed it, and nothing is answered on the wire.
func TestACeremonyAbortGoesOnlyToTheRelay(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)

		relayed := make(chan pairing.CeremonyAbort, 2)
		self.mpc.EXPECT().Abort(mock.Anything, mock.Anything).
			Run(func(_ context.Context, abort pairing.CeremonyAbort) { relayed <- abort }).Return(nil).Once()

		self.pairings.appear()
		self.expectMaybeSessions(t)
		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		before := len(stream.written())
		abort := pairing.CeremonyAbort{
			AttemptID:           ids.AttemptID(uuid.Must(uuid.NewV7())),
			AccountID:           ids.AccountID(uuid.New()),
			AccountManifestHash: "sha256:" + strings.Repeat("ab", 32),
		}
		stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameCeremonyAbort, CeremonyAbort: &abort})

		require.Equal(t, abort, takeSettled(t, relayed, "the abort never reached the relay"))
		require.Empty(t, relayed, "the relay was handed the abort twice")
		require.Empty(t, self.controls.announced(), "the abort reached the control lane")

		for _, frame := range stream.written()[before:] {
			require.Equal(t, pairing.SignerFrameHeartbeat, frame.Kind,
				"a ceremony_abort earned an answer frame of kind %s", frame.Kind)
		}

		requireStillRunning(t, self)
	})
}
