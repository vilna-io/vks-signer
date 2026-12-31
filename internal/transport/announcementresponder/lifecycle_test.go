package announcementresponder_test

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// A signer with no Hub is a healthy signer waiting for its manager. It polls
// the singleton on a fixed cadence and dials nothing at all, which is the half
// that matters: a supervisor that dialled an empty endpoint would be
// permanently in backoff instead of permanently UNPAIRED.
func TestUnpairedSupervisorPollsTheSingletonAndDialsNothing(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)

		self.start(t)
		self.awaitStatus(t, announcementresponder.StatusUnpaired)

		// One read at start, then one per poll interval.
		time.Sleep(3 * self.config.PairingPollInterval)
		synctest.Wait()
		require.Equal(t, 1+3, self.pairings.readCount(), "the singleton is not read once per poll interval")

		require.Zero(t, dialer.callCount(), "an unpaired signer dialled a Hub it does not have")
		require.Equal(t, announcementresponder.StatusUnpaired, self.supervisor.Status())
	})
}

// The moment a pairing exists the supervisor connects, without a restart and
// without any other prompt: the poll is the only signal.
func TestSupervisorConnectsAsSoonAsAPairingAppears(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)

		self.start(t)
		self.awaitStatus(t, announcementresponder.StatusUnpaired)

		self.pairings.appear()
		self.expectMaybeSessions(t)

		// The poll is the only signal: the next one finds the pairing.
		time.Sleep(self.config.PairingPollInterval)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)

		self.awaitStatus(t, announcementresponder.StatusConnected)
		require.Equal(t, []string{self.pairings.endpoint}, dialer.endpoints)
	})
}

// Fencing is durable and it happens BEFORE the connection: the value the hello
// signs is already persisted, so a Hub that accepts it is accepting a
// generation this signer cannot forget across a restart.
// Both halves are asserted -- that the counter advanced, and that the
// advanced value is the one signed.
func TestSupervisorSignsTheGenerationItPersistedBeforeConnecting(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		before := self.pairings.generation

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.handshake(t, stream)

		require.Equal(t, 1, self.pairings.advanceCount())
		require.Equal(t, uint64(before+1), hello.SessionGeneration,
			"the hello signed a generation the database does not hold")
		require.Equal(t, self.identity.meta.SignerID, hello.SignerID)
		require.Equal(t, self.hub.id, hello.HubID)
		require.Equal(t, protocol.SignerProtocolV1, hello.ProtocolVersion)
		require.Equal(t, testAnnouncement().Release, hello.Release,
			"the hello does not announce the release the composition root gave it")
		require.Equal(t, testAnnouncement().Capabilities, hello.Capabilities,
			"the hello does not announce the capabilities the composition root gave it")

		body := signedHelloBody(hello)

		require.NoError(t, body.Verify(self.identity.meta.IdentityPublicKey),
			"the hello does not verify under this signer's own identity key")

		// The signature covers the release and the capabilities: a hello whose
		// announcement was changed on the way does not verify.
		tampered := body
		tampered.Release = support.Release{Major: 9, Minor: 9, Patch: 9}
		require.Error(t, tampered.Verify(self.identity.meta.IdentityPublicKey),
			"the signature does not cover the release")

		tampered = body
		tampered.Capabilities = body.Capabilities[1:]
		require.Error(t, tampered.Verify(self.identity.meta.IdentityPublicKey),
			"the signature does not cover the capabilities")
	})
}

// The support status is information for the operator, never a reason to end
// a session: a Hub that says an update is available, or even required, is
// still served the same way as long as its hello verifies.
func TestASignedSupportStatusDoesNotChangeTheHandshake(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.awaitHello(t, stream)

		shape := self.hub.hello(self.identity.meta.SignerID, hello.HubNonce)
		shape.hubRelease = support.Release{Major: 2, Minor: 1, Patch: 0}
		shape.status = support.Status{
			State:                support.StateUpdateAvailable,
			LatestRelease:        support.Release{Major: 0, Minor: 10, Patch: 3},
			SupportedUntilUnixMs: time.Now().Add(24 * time.Hour).UnixMilli(),
			UpdateRequired:       true,
			Reason:               support.ReasonPatchRequired,
			Detail:               "apply 0.10.3",
		}
		stream.push(t, helloFrame(shape.sign(t)))

		self.awaitStatus(t, announcementresponder.StatusConnected)
	})
}

// Every reconnect fences again. A session that reused a generation could not
// preempt the stream it is replacing, which is the one thing the fence is for.
func TestEveryConnectionAdvancesTheFenceAgain(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		first := self.handshake(t, dialer.stream(t, 0))

		// End the first session the ordinary way: the Hub closed the stream.
		require.NoError(t, dialer.stream(t, 0).Close())

		second := self.handshake(t, self.redialed(t, 1))

		require.Equal(t, 2, self.pairings.advanceCount(),
			"the second connection did not advance the durable fence again")
		require.Equal(t, first.SessionGeneration+1, second.SessionGeneration,
			"the second session did not sign the generation the second advance persisted")
	})
}

// The persisted-invariant failure. A fence that stands still cannot preempt
// anything, so the process ends rather than connecting under a generation that
// says nothing.
func TestSupervisorTerminatesWhenTheFenceDoesNotAdvance(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)
		self.pairings.frozen = true

		self.start(t)

		err := self.failure(t)

		require.Error(t, err)
		require.ErrorContains(t, err, "did not advance")
		require.Zero(t, dialer.callCount(), "the supervisor connected under a fence that did not advance")
	})
}

// The hostile hellos. Each substitutes exactly one value, and none of them is
// trusted: the attempt ends, nothing the hello says is recorded, and the
// reason is logged at Error. The process stays up and connects again at the
// ordinary backoff -- a Hub that sends a hello this signer cannot accept is a
// Hub to keep trying, not a reason to stop serving the management API.
//
//nolint:paralleltest // swaps the global zerolog writer for each case.
func TestAHostileHubHelloEndsOnlyTheAttempt(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(t *testing.T, self *harness, shape *helloShape)
		message string
	}{
		{
			name: "signed by another key",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.signing = newHubKeys(t).private
			},
			message: "verifying the hub hello",
		},
		{
			name: "naming a hub id one byte away",
			mutate: func(t *testing.T, self *harness, shape *helloShape) {
				t.Helper()

				shape.hubID = oneByteOff(self.hub.id)
			},
			message: "this signer is paired with",
		},
		{
			name: "advertising an identity key this signer never pinned",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.advertised = newHubKeys(t).public
			},
			message: "did not pin",
		},
		{
			name: "speaking a protocol version newer than this build",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.version = protocol.SignerProtocolV1 + 1
			},
			message: "signer protocol",
		},
		{
			name: "speaking protocol version 0",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.version = 0
			},
			message: "signer protocol",
		},
		{
			name: "signing a hello body of another version",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.bodyVersion = artifacts.HubHelloBodyVersion + 1
			},
			message: "verifying the hub hello",
		},
		{
			name: "changing its support status after signing",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.tamper = func(hello *pairing.HubHello) {
					hello.Support.State = support.StateUpdateAvailable
				}
			},
			message: "verifying the hub hello",
		},
		{
			name: "changing its release after signing",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.tamper = func(hello *pairing.HubHello) {
					hello.HubRelease = support.Release{Major: 9, Minor: 0, Patch: 0}
				}
			},
			message: "verifying the hub hello",
		},
		{
			name: "signing a reason longer than any reason may be",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.status.Reason = support.Reason(strings.Repeat("r", support.MaxReasonBytes+1))
			},
			message: "validating the hub hello",
		},
		{
			name: "signing a reason that is not UTF-8",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.status.Reason = "patch\xff"
			},
			message: "validating the hub hello",
		},
		{
			name: "signing a detail longer than any detail may be",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.status.Detail = strings.Repeat("d", support.MaxDetailBytes+1)
			},
			message: "validating the hub hello",
		},
		{
			name: "signing a detail that is not UTF-8",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.status.Detail = "ends \xc3"
			},
			message: "validating the hub hello",
		},
		{
			name: "signing a latest release above the release limit",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.status.LatestRelease = support.Release{Major: support.MaxReleaseNumber + 1}
			},
			message: "validating the hub hello",
		},
		{
			name: "signing its own release above the release limit",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.hubRelease = support.Release{Patch: support.MaxReleaseNumber + 1}
			},
			message: "validating the hub hello",
		},
		{
			name: "addressed to another signer",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.signerID = ids.SignerID(uuid.New())
			},
			message: "is addressed to signer",
		},
		{
			name: "echoing a challenge of its own",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.nonce = bytes.Repeat([]byte{0xa5}, 32)
			},
			message: "does not echo this session's challenge",
		},
		{
			name: "echoing no challenge at all",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.nonce = nil
			},
			message: "does not echo this session's challenge",
		},
		{
			name: "sent long before this handshake",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.sentAt = time.Now().Add(-2 * time.Hour)
			},
			message: "freshness window",
		},
		{
			name: "sent from a clock far in the future",
			mutate: func(t *testing.T, _ *harness, shape *helloShape) {
				t.Helper()

				shape.sentAt = time.Now().Add(2 * time.Hour)
			},
			message: "freshness window",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectMaybeSessions(t)

				self.start(t)

				stream := dialer.stream(t, 0)
				hello := self.awaitHello(t, stream)

				shape := self.hub.hello(self.identity.meta.SignerID, hello.HubNonce)
				tc.mutate(t, self, &shape)
				stream.push(t, helloFrame(shape.sign(t)))

				self.redialed(t, 1)
				requireStillRunning(t, self)
				require.Empty(t, self.support.recorded(), "a hostile hello was recorded")
				require.Empty(t, self.settings.recorded(), "a hostile hello's name answer was recorded")
				requireErrorLine(t, logs, tc.message)
			})
		})
	}
}

// captureLogs points the global logger at a buffer for the rest of the test.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()

	logs := &syncBuffer{mu: sync.Mutex{}, buffer: bytes.Buffer{}}
	previous := log.Logger
	log.Logger = zerolog.New(logs)

	t.Cleanup(func() { log.Logger = previous })

	return logs
}

// requireErrorLine asserts, once the bubble settled, an Error-level line whose
// error names want.
func requireErrorLine(t *testing.T, logs *syncBuffer, want string) {
	t.Helper()

	synctest.Wait()

	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, `"level":"error"`) && strings.Contains(line, want) {
			return
		}
	}

	t.Fatalf("no Error line names %q", want)
}

// oneByteOff returns an identifier that differs from value in its last byte.
func oneByteOff(value ids.HubID) ids.HubID {
	raw := value.UUID()
	raw[len(raw)-1] ^= 0x01

	return ids.HubID(raw)
}

// An ordinary network failure ends the session and nothing else: the
// supervisor backs off, dials again, and the process stays up with readiness
// untouched.
func TestAnOrdinaryDialFailureReconnectsWithoutTouchingReadiness(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := newFakeDialer(refusingDial())
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)
		self.awaitStatus(t, announcementresponder.StatusBackoff)

		// The first two backoff steps: at most BackoffInitial, then at most
		// the doubled step, which BackoffMax caps.
		time.Sleep(self.config.BackoffInitial + self.config.BackoffMax)
		synctest.Wait()
		require.GreaterOrEqual(t, dialer.callCount(), 3, "the supervisor stopped reconnecting")

		require.Zero(t, self.withdrawn.Load(), "a reconnect withdrew readiness")

		select {
		case err := <-self.outcome:
			t.Fatalf("the process ended on an ordinary network failure: %v", err)
		default:
		}
	})
}

// Reconnect delays stay inside the configured window. Unbounded growth is the
// failure this asserts against: a signer that backs off for minutes is a
// signer an operator has to restart.
func TestReconnectDelaysStayInsideTheConfiguredWindow(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := newFakeDialer(refusingDial())
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			c.BackoffInitial = tick
			c.BackoffMax = 2 * tick
		})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		// Five delays between six dials, none longer than BackoffMax; without
		// the ceiling the delays double each time, each is at least half its
		// step's ceiling, and the sixth dial comes after 0.5+1+2+4+8 = 15.5
		// ticks at the earliest, past the 10 this test waits.
		time.Sleep(5 * self.config.BackoffMax)
		synctest.Wait()
		require.GreaterOrEqual(t, dialer.callCount(), 6, "a reconnect delay grew past the configured ceiling")
	})
}

// A heartbeat that stops is an ordinary reconnect. Nothing about the Hub going
// quiet says anything about this signer's own state.
func TestAHubThatStopsAnsweringIsReconnected(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		// The one deadline this test is about: the suite's default is an hour, at
		// which a Hub that says nothing would be tolerated for an hour and
		// nothing under test would ever run.
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			c.HeartbeatTimeout = livenessDeadline
		})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// Nothing more is pushed: the Hub has gone quiet. The deadline is read
		// on the heartbeat tick, so the session ends at most one interval after
		// it, and the reconnect follows within one backoff step.
		time.Sleep(self.config.HeartbeatTimeout + self.config.HeartbeatInterval + self.config.BackoffMax)
		synctest.Wait()
		require.GreaterOrEqual(t, dialer.callCount(), 2, "the session survived a Hub that stopped answering")

		require.Zero(t, self.withdrawn.Load(), "a heartbeat timeout withdrew readiness")
	})
}

// And the deadline is checked while a WRITE is blocked, which is the shape a
// Hub that stops reading actually has: the socket stays open, the session
// stays CONNECTED, and the writer sits inside flow control. A writer that did
// the send inline would never look at its own ticker again, and this signer
// would stay attached to a dead peer for as long as the peer liked.
func TestTheLivenessDeadlineIsCheckedWhileAWriteIsBlocked(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		// Shortened for the same reason as the test above: the deadline is what
		// is under test, and the suite's default would never be reached.
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			c.HeartbeatTimeout = livenessDeadline
		})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// From here every send waits for the stream to close, and the Hub says
		// nothing more.
		stream.blockSends()

		// The deadline, the tick that reads it, and one backoff step.
		time.Sleep(self.config.HeartbeatTimeout + self.config.HeartbeatInterval + self.config.BackoffMax)
		synctest.Wait()
		require.GreaterOrEqual(t, dialer.callCount(), 2, "a blocked write outlived the liveness deadline")

		require.Zero(t, self.withdrawn.Load(), "a heartbeat timeout withdrew readiness")
	})
}

// A session this signer no longer owns closes without mutating anything, and
// the next connection fences a higher generation and wins. It is never a
// process failure: preemption is the fence working, not a trust failure.
func TestAPreemptedSessionReconnectsWithoutMutatingDomainState(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		// The suite's default liveness deadline is an hour, and this test needs
		// it long: preemption has to be the only thing that can end this session.
		// Under a short deadline a Hub that says nothing more would end it
		// anyway, and the test would pass without the code under test ever
		// running.
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)
		first := self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		dialer.stream(t, 0).push(t, pairing.HubFrame{
			Kind: pairing.HubFrameError,
			Error: &pairing.ProtocolError{
				Code: pairing.ErrorSessionPreempted, Message: "a newer session is authoritative",
			},
		})

		second := self.handshake(t, self.redialed(t, 1))

		require.Greater(t, second.SessionGeneration, first.SessionGeneration)
		require.Empty(t, self.steps.recorded(), "a preempted session ran shutdown work")
		require.Zero(t, self.withdrawn.Load())
	})
}

// The same, through the other door: a heartbeat naming a generation this
// session does not hold.
func TestAHeartbeatForAnotherGenerationEndsOnlyThatSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		// The suite's default liveness deadline is an hour, and this test needs
		// it long: the silence that follows the fenced heartbeat would otherwise
		// end the session, and the fencing check is never what this test
		// observes.
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)
		first := self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		dialer.stream(t, 0).push(t, pairing.HubFrame{
			Kind: pairing.HubFrameHeartbeat,
			Heartbeat: &pairing.Heartbeat{
				SignerID: self.identity.meta.SignerID, SessionGeneration: first.SessionGeneration - 1,
				SentAtUnixMs: time.Now().UnixMilli(),
			},
		})

		second := self.handshake(t, self.redialed(t, 1))
		require.Greater(t, second.SessionGeneration, first.SessionGeneration)
		require.Zero(t, self.withdrawn.Load())
	})
}

// A recovered panic inside a session task is a bug in this process. Converting
// it into reconnect noise would hide it behind a retry loop that looks exactly
// like an unreachable Hub.
//
// This test races the silence deadline, which is why it runs at the suite's
// default of an hour: the panic travels on the next heartbeat, and a deadline
// that expired first would end the session with a RETRYABLE failure, which
// reconnects onto a stream nothing answers. That is the very confusion the
// test exists to refuse, so it must not be what the test itself observes.
func TestAPanicInASessionTaskEndsTheProcess(t *testing.T) {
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

		stream.mu.Lock()
		stream.panicOnSend = true
		stream.mu.Unlock()

		// The next heartbeat is the send that panics.
		time.Sleep(self.config.HeartbeatInterval)

		err := self.failure(t)

		require.Error(t, err)
		require.ErrorContains(t, err, "a session task panicked")

		// Exactly one connection, not "fewer than three": a panic ends the
		// process, so the ONE dial this test made is all there may ever be. It is
		// also what proves the liveness deadline never fired — a session that
		// died of silence first would have dialled again.
		require.Equal(t, 1, dialer.callCount(), "the panic was retried as if it were a network failure")
	})
}

// The same rule on the strand a hostile Hub actually reaches: a control
// reaction that panics ends the process through the supervisor's own sequence
// rather than killing it where it stands.
//
// The distinction is the whole point. The Hub is unauthenticated here, so a
// crafted frame reaching a defect in a reaction is a shape this signer has to
// survive as a PROCESS: uncaught, the runtime stops it with no shutdown at
// all, so a share that was mid-ceremony stays PENDING and a live attempt stays
// RUNNING for the next process to puzzle over. Contained, it travels as the
// error this test observes, and the supervisor quarantines and ends them
// first. It still ends the process — a panic is a bug, not a refusal.
func TestAPanickingControlReactionEndsTheProcessRatherThanCrashingIt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectSession(t)

		self.controls.panicking = "a session task panicked inside a control reaction"

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, controlFrame(pairing.ControlSigningAttempt, ids.AttemptID(uuid.New())))

		err := self.failure(t)

		require.Error(t, err)
		require.ErrorContains(t, err, "a session task panicked")
		require.Equal(t, 1, dialer.callCount(), "the panic was retried as if it were a network failure")
	})
}

// A panic raised inside a control reaction is contained, then reported twice on
// purpose: the supervisor's own line says why the process is ending, and the exit
// funnel reports the error it returns. Neither carries the panic's value, which is
// whatever the reacting code passed: the line names the type and the frames.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAContainedPanicIsLoggedWithoutItsValue(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		const sentinel = "PANIC_VALUE_SENTINEL_password-hunter2"

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectSession(t)

		self.controls.panicking = sentinel

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, controlFrame(pairing.ControlSigningAttempt, ids.AttemptID(uuid.New())))

		require.Error(t, self.failure(t))

		synctest.Wait()
		require.Contains(t, logs.String(), "a ceremony run panicked with no session left to report it to")

		require.Contains(t, logs.String(), `"error":"panic: string"`)
		require.NotContains(t, logs.String(), sentinel)
	})
}

// syncBuffer is a log sink safe for the supervisor's goroutines to write while a
// test reads it.
type syncBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *syncBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buffer.Write(data)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buffer.String()
}

// A frame the adapter reports as outside the contract, with no class it kept,
// is answered as unsupported, as a frame this build does not know is: the
// session goes on and the process stays up. Nothing the Hub sends after the
// handshake ends the process.
func TestAnUnmappableFrameFromTheAdapterIsAnsweredAndTheSessionGoesOn(t *testing.T) {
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

		stream.failNextRead(pairing.HubFrame{}, werr.Wrapf(pairing.ErrUnmappableFrame, "receiving from the Hub"))

		awaitFrame(t, stream, isUnsupportedMessage, "the frame outside the contract was not answered")
		require.Equal(t, 1, dialer.callCount(), "a frame outside the contract ended the session")
		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
		requireStillRunning(t, self)
	})
}

// A second hello inside an established session cannot be told from an attempt
// to restart the trust decision, so the session ends. The process does not:
// the next attempt makes the trust decision afresh, on its own challenge.
func TestASecondHelloInsideASessionEndsOnlyTheSession(t *testing.T) {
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

		stream.push(t, helloFrame(self.hub.hello(self.identity.meta.SignerID, hello.HubNonce).sign(t)))

		self.handshake(t, self.redialed(t, 1))
		self.awaitStatus(t, announcementresponder.StatusConnected)
		requireStillRunning(t, self)
	})
}

// Local identity that cannot be read is a local invariant failure: reconnecting
// cannot fix it, and a supervisor that retried it would spin forever.
func TestUnreadableLocalIdentityEndsTheProcess(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)
		self.identity.failing = errDialRefused

		self.start(t)

		err := self.failure(t)

		require.Error(t, err)
		require.ErrorContains(t, err, "reading this signer's identity")
	})
}

// The Hub's own attempt-terminal codes close one attempt, never the session:
// an attempt this signer no longer owns says nothing about the connection
// carrying it.
func TestAnAttemptTerminalCodeLeavesTheSessionRunning(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		// The suite's default liveness deadline is an hour, and this test needs
		// it long: what is under test is that an attempt-scoped code does not end
		// the session, and a Hub that says nothing else afterwards would end it
		// for the unrelated reason that it went quiet.
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		for _, code := range []pairing.ErrorCode{
			pairing.ErrorStaleAttempt, pairing.ErrorAttemptExpired, pairing.ErrorEnvelopeReplay,
			pairing.ErrorInvalidEnvelope, pairing.ErrorNativeStateLost, pairing.ErrorPublicKeyMismatch,
			pairing.ErrorAccountStateInvalid, pairing.ErrorIntentInvalid,
		} {
			stream.push(t, pairing.HubFrame{
				Kind:  pairing.HubFrameError,
				Error: &pairing.ProtocolError{Code: code, Message: "one attempt is over"},
			})
		}

		// Still the same session, still connected, still the first stream.
		require.Never(t, func() bool { return dialer.callCount() > 1 },
			20*tick, tick, "an attempt-scoped error ended the session")
		require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
	})
}

// The two codes that say the Hub will not serve this signer end the session
// they arrive in, logged at Error: a reconnect alone may not repair them. They
// never end the process; the next connection asks the Hub again.
//
//nolint:paralleltest // swaps the global zerolog writer for each case.
func TestASessionTerminalCodeEndsOnlyTheSession(t *testing.T) {
	for _, code := range []pairing.ErrorCode{
		pairing.ErrorUnsupportedProtocol, pairing.ErrorIdentityMismatch,
	} {
		t.Run(code.String(), func(t *testing.T) {
			logs := captureLogs(t)

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectMaybeSessions(t)

				self.start(t)

				stream := dialer.stream(t, 0)
				self.handshake(t, stream)
				self.awaitStatus(t, announcementresponder.StatusConnected)

				stream.push(t, pairing.HubFrame{
					Kind:  pairing.HubFrameError,
					Error: &pairing.ProtocolError{Code: code, Message: "this session is refused"},
				})

				self.handshake(t, self.redialed(t, 1))
				self.awaitStatus(t, announcementresponder.StatusConnected)
				requireStillRunning(t, self)
				requireErrorLine(t, logs, code.String())
			})
		})
	}
}

// The replay this challenge exists to stop, driven end to end rather than
// asserted on a field: a HubHello captured from a completed handshake is
// offered to the NEXT one. Every value it binds — hub id, signer id, hub key,
// version — is still correct; only the challenge has moved on. Without the
// echo check it would authenticate, forever, and a Hub key that leaked once
// would never stop being usable.
func TestACapturedHubHelloCannotAuthenticateTheNextHandshake(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		// One complete, honest handshake — and keep what the Hub said.
		first := self.awaitHello(t, dialer.stream(t, 0))
		captured := self.hub.hello(self.identity.meta.SignerID, first.HubNonce).sign(t)
		dialer.stream(t, 0).push(t, helloFrame(captured))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// End that session the ordinary way, then replay the captured hello at
		// the fresh one.
		require.NoError(t, dialer.stream(t, 0).Close())

		second := self.awaitHello(t, self.redialed(t, 1))
		require.NotEqual(t, first.HubNonce, second.HubNonce, "the challenge was reused across sessions")

		dialer.stream(t, 1).push(t, helloFrame(captured))

		// Refused: the attempt ends, and the next one draws yet another
		// challenge.
		third := self.awaitHello(t, self.redialed(t, 2))
		require.NotEqual(t, second.HubNonce, third.HubNonce)
		requireStillRunning(t, self)
	})
}

// The challenge is fresh per connection and wide enough to be one.
func TestEveryHandshakeDrawsItsOwnChallenge(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		first := self.handshake(t, dialer.stream(t, 0))
		require.Len(t, first.HubNonce, 32, "the hello carries no freshness challenge")

		require.NoError(t, dialer.stream(t, 0).Close())

		second := self.handshake(t, self.redialed(t, 1))
		require.NotEqual(t, first.HubNonce, second.HubNonce)
	})
}

// A heartbeat for another SIGNER is not the same failure as one for another
// generation: losing a fencing race is something this signer is allowed to
// lose, while a Hub that believes it is talking to somebody else cannot be
// listened to on this stream any more. The session ends, logged at Error; the
// process does not, and the next connection proves both identities afresh.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAHeartbeatForAnotherSignerEndsOnlyTheSession(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, pairing.HubFrame{
			Kind: pairing.HubFrameHeartbeat,
			Heartbeat: &pairing.Heartbeat{
				SignerID:          ids.SignerID(uuid.New()),
				SessionGeneration: hello.SessionGeneration,
				SentAtUnixMs:      time.Now().UnixMilli(),
			},
		})

		self.handshake(t, self.redialed(t, 1))
		self.awaitStatus(t, announcementresponder.StatusConnected)
		requireStillRunning(t, self)
		requireErrorLine(t, logs, "beat for signer")
	})
}

// The peer's own words never reach a local error or a log line. Everything
// this signer needs to act is the code and the identifiers beside it, and text
// an untrusted Hub chose has no business in this process's diagnostics.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestThePeersMessageTextNeverReachesALocalError(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, pairing.HubFrame{
			Kind: pairing.HubFrameError,
			Error: &pairing.ProtocolError{
				Code: pairing.ErrorIdentityMismatch, Message: "PEER-CONTROLLED-TEXT",
			},
		})

		requireErrorLine(t, logs, "IDENTITY_MISMATCH")
		require.NotContains(t, logs.String(), "PEER-CONTROLLED-TEXT")
		requireStillRunning(t, self)
	})
}

// The custodian signs under the SESSION's context, not a background one. It is
// the process's identity key: a signature that cannot be interrupted is a stop
// that waits for whatever the key custody is waiting for.
func TestTheHelloIsSignedUnderTheSessionContext(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		require.True(t, self.identity.cancellable.Load(),
			"the hello was signed under a context no stop can reach")
	})
}

// The same property one step later: a stop arriving while the handshake is
// waiting for the Hub's hello must end that wait. The handshake has a bound of
// its own, and a process that spent it on every stop would look wedged.
func TestAStopDuringTheHandshakeIsPrompt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			// The handshake's bound: only the stop reaching into the
			// handshake can end it before this timer.
			c.HandshakeTimeout = time.Hour
		})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		// The signer has spoken; the Hub never answers.
		self.awaitHello(t, dialer.stream(t, 0))

		elapsed, err := self.stopTimed()
		require.NoError(t, err)

		// Nothing the stop waits on here has a timer of its own: the drain
		// hooks of this harness return at once, so a stop that cancels the
		// handshake takes no time at all, and one that does not takes the
		// handshake's bound.
		require.Zero(t, elapsed, "the stop waited out the handshake bound instead of cancelling it")
	})
}

// Any frame the contract refuses in place of the Hub's hello -- a frame of
// any class whose payload breaks the rules, or one this build does not know --
// ends the attempt as the Hub's failure, logged at Error, as an unreadable
// hello does: a reconnect alone will not repair it. The process stays up.
//
//nolint:paralleltest // swaps the global zerolog writer for each case.
func TestARefusedFrameInPlaceOfTheHelloEndsTheAttemptAtError(t *testing.T) {
	for name, frame := range map[string]pairing.HubFrame{
		"a heartbeat":     {Kind: pairing.HubFrameHeartbeat},
		"a relay receipt": {Kind: pairing.HubFrameRelayStored},
		"a control": {
			Kind: pairing.HubFrameControl, Control: &pairing.Control{Class: pairing.ControlVaultLineage},
		},
		"a frame of an unknown kind": {Kind: pairing.HubFrameUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectMaybeSessions(t)

				self.start(t)

				stream := dialer.stream(t, 0)
				self.awaitHello(t, stream)

				stream.failNextRead(
					frame,
					werr.Wrapf(pairing.ErrUndecodableFrame, "the Hub frame violates the protobuf contract"),
				)

				self.redialed(t, 1)
				requireStillRunning(t, self)
				requireErrorLine(t, logs, "violates the protobuf contract")
			})
		})
	}
}

// A frame the adapter could not map during the handshake ends the attempt,
// as every other failure of the Hub's hello does: the worker connects again
// at the ordinary backoff and logs why at Error, and the process stays up.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAnUnmappableFrameDuringTheHandshakeEndsOnlyTheAttempt(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.awaitHello(t, stream)

		stream.failNextRead(pairing.HubFrame{},
			werr.Wrapf(pairing.ErrUnmappableFrame, "the Hub session frame violates the protobuf contract"))

		self.redialed(t, 1)
		requireStillRunning(t, self)
		requireErrorLine(t, logs, "violates the protobuf contract")
	})
}

// A hub hello the adapter could not read keeps its kind, and it is an
// ordinary failed attempt too, logged at Error.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAnUndecodableHubHelloEndsOnlyTheAttempt(t *testing.T) {
	logs := captureLogs(t)

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.awaitHello(t, stream)

		stream.failNextRead(pairing.HubFrame{Kind: pairing.HubFrameHello},
			werr.Wrapf(pairing.ErrUndecodableFrame, "decoding hub_release_version"))

		self.redialed(t, 1)
		requireStillRunning(t, self)
		require.Empty(t, self.support.recorded())
		requireErrorLine(t, logs, "decoding hub_release_version")
	})
}

// Inside a session a second hello ends the session whether or not it decoded:
// a malformed one is out of place exactly as a well-formed one is.
func TestAnUndecodableSecondHelloEndsOnlyTheSession(t *testing.T) {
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

		stream.failNextRead(pairing.HubFrame{Kind: pairing.HubFrameHello},
			werr.Wrapf(pairing.ErrUndecodableFrame, "decoding hub_id"))

		self.handshake(t, self.redialed(t, 1))
		self.awaitStatus(t, announcementresponder.StatusConnected)
		requireStillRunning(t, self)
	})
}

// An attempt-terminal code that names NO attempt is informational, and the
// session carries on.
//
// The Hub answers a resource-level refusal — a manifest acceptance it will not
// take, a certificate acceptance, a transaction approval — with STALE_ATTEMPT
// carrying the resource and no attempt at all. A signer that treated the code
// alone as an attempt to close would dereference an identifier nobody sent.
func TestAnAttemptTerminalCodeNamingNoAttemptKeepsTheSession(t *testing.T) {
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

		stream.push(t, pairing.HubFrame{
			Kind: pairing.HubFrameError,
			Error: &pairing.ProtocolError{
				Code:              pairing.ErrorStaleAttempt,
				Message:           "this manifest is locked",
				ControlResourceID: []byte("an account this signer named"),
				SignerID:          self.identity.meta.SignerID,
			},
		})

		// The session survives it, and goes on working: a control announced
		// afterwards is still reacted to.
		stream.push(t, controlFrame(pairing.ControlVaultInvitation, ids.AttemptID{}))

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the session ended on a refusal that named no attempt")

		self.awaitStatus(t, announcementresponder.StatusConnected)

		// No Terminate expectation is armed: an unexpected call fails the test by
		// name, which is how the mock spells "this was never routed to the relay
		// plane".
	})
}

// The same code NAMING an attempt is routed to the relay plane, which owns
// both the live computation and the row.
//
// This is the other half of the test above, and without it that one passes
// vacuously: a runtime that ignored every reported condition would look
// identical from the outside.
func TestAnAttemptTerminalCodeNamingAnAttemptIsRoutedToTheRelayPlane(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		terminated := self.expectTerminations(t, 1)
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		attempt := ids.AttemptID(uuid.New())

		stream.push(t, pairing.HubFrame{
			Kind: pairing.HubFrameError,
			Error: &pairing.ProtocolError{
				Code:      pairing.ErrorEnvelopeReplay,
				Message:   "this message id already arrived carrying different bytes",
				AttemptID: attempt,
				SignerID:  self.identity.meta.SignerID,
			},
		})

		reported := takeSettled(t, terminated, "the reported condition never reached the relay plane")
		require.Equal(t, attempt, reported.AttemptID)
		require.Equal(t, pairing.ErrorEnvelopeReplay, reported.Code)

		// And the session survives it: an attempt-scoped failure says nothing
		// about the connection carrying it.
		self.awaitStatus(t, announcementresponder.StatusConnected)
	})
}

// HandshakeTimeout must bound Send as well as Recv: flow control can block the
// hello when a peer accepts a connection but never reads.
func TestAHandshakeWhoseSendNeverDrainsEndsWithinTheBound(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpensUnread()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		// A second dial is the observable end of the first handshake: the session
		// ended itself and the retry loop ran. Without the bound the first send
		// never returns and this stays at one dial forever.
		time.Sleep(self.config.HandshakeTimeout + self.config.BackoffMax)
		synctest.Wait()
		require.GreaterOrEqual(t, dialer.callCount(), 2,
			"the handshake never ended, so the supervisor never reconnected")

		require.NoError(t, self.stop(t))
	})
}

// SESSION_PREEMPTED still drains exactly one session, and it still does so
// when the refusal is stamped with the identifiers relay 0.3.0 renamed.
//
// The refusal carries an account id beside the attempt id, on the same
// ProtocolError that carries every attempt-terminal code. The two arms of the
// closed action table are one switch apart, and the axes beside the code are
// what an attempt-terminal arm acts on — so a preemption naming an account and
// an attempt is precisely the frame a wrong arm would route to the relay plane
// and close a live computation over.
//
// What must hold: the session ends and the next one is fenced above it, no
// shutdown work runs, readiness is untouched, and the relay plane is told
// nothing at all.
func TestPreemptionStillDrainsUnderTheNewIDs(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		// The suite's default liveness deadline is an hour, and this test needs it
		// long: preemption has to be the only thing that can end this session.
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)
		first := self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		epoch := uint64(2)

		dialer.stream(t, 0).push(t, pairing.HubFrame{
			Kind: pairing.HubFrameError,
			Error: &pairing.ProtocolError{
				Code:              pairing.ErrorSessionPreempted,
				Message:           "a newer session is authoritative",
				AccountID:         ids.AccountID(uuid.New()),
				AttemptID:         ids.AttemptID(uuid.New()),
				KeyEpoch:          &epoch,
				MessageID:         ids.MessageID(uuid.New()),
				SignerID:          self.identity.meta.SignerID,
				SessionGeneration: first.SessionGeneration,
			},
		})

		second := self.handshake(t, self.redialed(t, 1))

		require.Greater(t, second.SessionGeneration, first.SessionGeneration,
			"the next session was not fenced above the preempted one")
		require.Empty(t, self.steps.recorded(), "a preempted session ran shutdown work")
		require.Zero(t, self.withdrawn.Load(), "a preempted session withdrew readiness")
		// No Terminate expectation is armed: an unexpected call fails the test by
		// name, which is how the mock spells "a preemption naming an attempt was
		// not routed to the relay plane".
	})
}

// A running control reaction must not keep its expired session or reconnect
// loop blocked. ignoreCtx models native work after Relay.Open, which no longer
// follows the announcement context; only the strand's select releases the
// session while that work continues.
func TestARunOutlivesTheSessionThatSubmittedItAndAnswersAReconnect(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.controls.block = make(chan struct{})
		self.controls.ignoreCtx = true
		self.controls.reply = &pairing.SignerFrame{
			Kind: pairing.SignerFrameResponse,
			Response: &pairing.ControlResponse{
				Class: pairing.ResponseKeyAttestation,
				Artifact: pairing.SignedArtifact{
					Canonical: []byte("the attestation"), IdentitySignature: []byte("the signature"),
				},
			},
		}

		self.start(t)

		first := dialer.stream(t, 0)
		self.handshake(t, first)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		first.push(t, controlFrame(pairing.ControlAccountManifest, ids.AttemptID(uuid.New())))

		synctest.Wait()
		require.Len(t, self.controls.announced(), 1, "the reaction this test breaks the session under never started")

		// The reaction is still blocked — nothing has released it — when the
		// stream closes. A session that had to wait for it would still be
		// waiting for the rest of this test.
		require.NoError(t, first.Close())

		// If controlStrand were still awaited by serve's own task group, this
		// would time out: the first session's inner task group cannot return
		// while a call ignoreCtx keeps alive is still running on it, so
		// connectOnce would never reach a second dial. Reaching StatusConnected
		// here, with the reaction demonstrably still blocked, is this fix's own
		// select (strands.go) returning the moment the session's context ends
		// rather than the moment the reaction does.
		second := self.redialed(t, 1)
		self.handshake(t, second)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		require.Len(t, self.controls.announced(), 1,
			"the reconnect re-ran the reaction instead of leaving the original run to finish")
		require.Zero(t, self.controls.finishedCount(),
			"the original run ended on its own before this test released it")

		close(self.controls.block)

		// The run itself — not a resubmission — is what finishes: the runner
		// (runner.go) kept it alive under its own context the whole time the
		// first session was gone and the second was coming up, exactly as the
		// production path relies on a re-announcement finding ErrJobBusy, or the
		// already-committed row, rather than a second native run
		// (ceremonies.go/settle).
		synctest.Wait()
		require.Equal(t, 1, self.controls.finishedCount(), "the run this session no longer waited for never returned")
		require.Len(t, self.controls.announced(), 1,
			"a second call appeared where only the first run's own completion was expected")
	})
}
