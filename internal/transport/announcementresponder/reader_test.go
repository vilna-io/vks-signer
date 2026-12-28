package announcementresponder_test

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// The schema only grows, so a frame this build does not recognise is a Hub
// speaking a newer contract. After the handshake it is answered with
// UNSUPPORTED_MESSAGE, once, and the session goes on: the Hub's later
// heartbeats are still accepted and this signer keeps beating.
func TestAFrameThisSignerDoesNotKnowIsAnsweredAndTheSessionGoesOn(t *testing.T) {
	t.Parallel()

	// The empty kind is a frame that never said what it is, the shape an
	// adapter would hand over for a payload it read nothing from.
	for name, kind := range map[string]pairing.HubFrameKind{
		"the unknown kind": pairing.HubFrameUnknown,
		"the empty kind":   "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectSession(t)

				self.start(t)

				stream := dialer.stream(t, 0)
				hello := self.handshake(t, stream)
				self.awaitStatus(t, announcementresponder.StatusConnected)

				stream.push(t, pairing.HubFrame{Kind: kind})

				answer := awaitFrame(t, stream, isUnsupportedMessage, "the unknown frame was not answered")
				require.Equal(t, self.identity.meta.SignerID, answer.Error.SignerID)
				require.Equal(t, hello.SessionGeneration, answer.Error.SessionGeneration)

				stream.push(t, pairing.HubFrame{
					Kind: pairing.HubFrameHeartbeat,
					Heartbeat: &pairing.Heartbeat{
						SignerID: self.identity.meta.SignerID, SessionGeneration: hello.SessionGeneration,
						SentAtUnixMs: time.Now().UnixMilli(),
					},
				})

				synctest.Wait()

				beats := countFrames(stream, pairing.SignerFrameHeartbeat)

				time.Sleep(self.config.HeartbeatInterval)
				synctest.Wait()
				require.Greater(t, countFrames(stream, pairing.SignerFrameHeartbeat), beats,
					"the session stopped beating after an unknown frame")

				require.Equal(t, 1, countUnsupported(stream), "one unknown frame was answered more than once")
				require.Equal(t, 1, dialer.callCount(), "an unknown frame ended the session")
				require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
				requireStillRunning(t, self)
			})
		})
	}
}

// Every unknown frame earns its own answer: the Hub learns about each one it
// sent, and the answers ride the writer like every other refusal.
func TestEveryUnknownFrameIsAnsweredOnItsOwn(t *testing.T) {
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

		for range 3 {
			stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameUnknown})
		}

		synctest.Wait()
		require.Equal(t, 3, countUnsupported(stream), "the unknown frames were not each answered once")
		requireStillRunning(t, self)
	})
}

// A protocol error this signer does not act on -- an UNSUPPORTED_MESSAGE, a
// code a later contract added, one the adapter could not read -- is noted and
// nothing more. It is never answered with a protocol error, and the session
// goes on.
func TestAProtocolErrorThisSignerDoesNotActOnLeavesTheSessionRunning(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, stream *fakeStream){
		"UNSUPPORTED_MESSAGE": func(t *testing.T, stream *fakeStream) {
			t.Helper()

			stream.push(t, pairing.HubFrame{
				Kind:  pairing.HubFrameError,
				Error: &pairing.ProtocolError{Code: pairing.ErrorUnsupportedMessage},
			})
		},
		"a code this build does not declare": func(t *testing.T, stream *fakeStream) {
			t.Helper()

			stream.push(t, pairing.HubFrame{
				Kind:  pairing.HubFrameError,
				Error: &pairing.ProtocolError{Code: pairing.ErrorCode(99)},
			})
		},
		"one the adapter could not read": func(t *testing.T, stream *fakeStream) {
			t.Helper()

			stream.failNextRead(pairing.HubFrame{Kind: pairing.HubFrameError, Error: &pairing.ProtocolError{}},
				werr.Wrapf(pairing.ErrUndecodableFrame, "protocol error frame carries no code"))
		},
	}

	for name, send := range cases {
		t.Run(name, func(t *testing.T) {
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

				send(t, stream)

				require.Never(t, func() bool { return countFrames(stream, pairing.SignerFrameError) > 0 },
					20*tick, tick, "a protocol error was answered with a protocol error")
				require.Equal(t, 1, dialer.callCount(),
					"a protocol error this signer does not act on ended the session")
				require.Equal(t, announcementresponder.StatusConnected, self.supervisor.Status())
				requireStillRunning(t, self)
			})
		})
	}
}

// What the log says about an unknown code is its number and nothing the Hub
// wrote: a peer's text never reaches this signer's log.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAnUnknownCodeIsLoggedByItsNumber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs syncBuffer

		previous := log.Logger
		log.Logger = zerolog.New(&logs)

		t.Cleanup(func() { log.Logger = previous })

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, pairing.HubFrame{
			Kind:  pairing.HubFrameError,
			Error: &pairing.ProtocolError{Code: pairing.ErrorCode(99), Message: "peer-chosen text"},
		})

		synctest.Wait()
		require.Contains(t, logs.String(), `"code":99`, "the unknown code was not logged by its number")
		require.NotContains(t, logs.String(), "peer-chosen text")
	})
}

// Before the handshake completes, only the Hub's hello or its refusal of
// this signer's hello may arrive. Anything else -- a frame this build does not
// know, a protocol error, a heartbeat -- ends the attempt: the worker connects
// again at the ordinary backoff and the process keeps running.
func TestAnyOtherFrameBeforeTheHandshakeEndsOnlyTheAttempt(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, stream *fakeStream){
		"an unknown frame": func(t *testing.T, stream *fakeStream) {
			t.Helper()

			stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameUnknown})
		},
		"UNSUPPORTED_PROTOCOL": func(t *testing.T, stream *fakeStream) {
			t.Helper()

			stream.push(t, pairing.HubFrame{
				Kind:  pairing.HubFrameError,
				Error: &pairing.ProtocolError{Code: pairing.ErrorUnsupportedProtocol},
			})
		},
		"a protocol error the adapter could not read": func(t *testing.T, stream *fakeStream) {
			t.Helper()

			stream.failNextRead(pairing.HubFrame{Kind: pairing.HubFrameError, Error: &pairing.ProtocolError{}},
				werr.Wrapf(pairing.ErrUndecodableFrame, "protocol error frame carries no code"))
		},
		"a heartbeat": func(t *testing.T, stream *fakeStream) {
			t.Helper()

			stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameHeartbeat, Heartbeat: &pairing.Heartbeat{}})
		},
	}

	for name, send := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectMaybeSessions(t)

				self.start(t)

				stream := dialer.stream(t, 0)
				self.awaitHello(t, stream)

				send(t, stream)

				time.Sleep(self.config.BackoffMax)
				synctest.Wait()
				require.GreaterOrEqual(t, dialer.callCount(), 2, "the attempt was not given up and retried")
				require.Zero(t, countFrames(stream, pairing.SignerFrameError),
					"a frame before the handshake was answered")
				require.Empty(t, self.support.recorded(), "an attempt that never shook hands recorded an answer")
				requireStillRunning(t, self)
			})
		})
	}
}

// A Hub that accepts the hello and closes the stream at once has not shown
// the backoff did its job, so the delay keeps widening: only a session that
// lasted one heartbeat interval resets it. Without that, such a Hub would have
// this signer reconnecting at the first step forever.
func TestASessionThatEndsAtOnceDoesNotResetTheBackoff(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, func(c *announcementresponder.Config) {
			c.BackoffInitial = tick
			c.BackoffMax = 64 * tick
			c.HeartbeatInterval = 10 * tick
		})
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		const quick = 5

		// The delay before dial n is drawn from the top half of the step
		// tick * 2^(n-1), so each dial has happened once its step passed.
		// Reset after every session, each delay would be at most one tick.
		redial := func(index int) *fakeStream {
			if index > 0 {
				time.Sleep(min(self.config.BackoffInitial<<(index-1), self.config.BackoffMax))
			}

			return dialer.stream(t, index)
		}

		var closed time.Time

		for index := range quick {
			stream := redial(index)
			self.handshake(t, stream)
			synctest.Wait()

			closed = time.Now()
			require.NoError(t, stream.Close())
		}

		stream := redial(quick)

		// The delay is from the end of the last quick session to the next
		// dial: on the bubble's clock the test's own wait for each dial sits
		// between that dial and the close of its session.
		delay := dialer.dialedAt(quick).Sub(closed)
		require.GreaterOrEqual(t, delay, 8*tick,
			"a session that ended at once reset the backoff (the last delay was %s)", delay)

		// A session that lasted the heartbeat interval does reset it.
		self.handshake(t, stream)
		time.Sleep(10 * tick)

		closed = time.Now()
		require.NoError(t, stream.Close())

		time.Sleep(self.config.BackoffInitial)
		dialer.stream(t, quick+1)

		delay = dialer.dialedAt(quick + 1).Sub(closed)
		require.LessOrEqual(t, delay, tick,
			"a session that lasted a heartbeat interval did not reset the backoff (the delay was %s)", delay)
	})
}

func isUnsupportedMessage(frame pairing.SignerFrame) bool {
	return frame.Kind == pairing.SignerFrameError && frame.Error != nil &&
		frame.Error.Code == pairing.ErrorUnsupportedMessage
}

func countUnsupported(stream *fakeStream) int {
	count := 0

	for _, frame := range stream.written() {
		if isUnsupportedMessage(frame) {
			count++
		}
	}

	return count
}

func countFrames(stream *fakeStream, kind pairing.SignerFrameKind) int {
	count := 0

	for _, frame := range stream.written() {
		if frame.Kind == kind {
			count++
		}
	}

	return count
}

// requireStillRunning fails if the supervisor has ended.
func requireStillRunning(t *testing.T, self *harness) {
	t.Helper()

	select {
	case err := <-self.outcome:
		t.Fatalf("the process ended: %v", err)
	default:
	}
}

// The two codes that say the Hub will not serve this signer at all still end
// only the attempt before the handshake, but they are logged at Error with a
// hint at what an operator has to fix: a reconnect alone will not.
//
//nolint:paralleltest // swaps the global zerolog writer for each case.
func TestARefusingCodeBeforeTheHandshakeIsLoggedWithAHint(t *testing.T) {
	for _, tc := range []struct {
		code pairing.ErrorCode
		hint string
	}{
		{code: pairing.ErrorUnsupportedProtocol, hint: "does not speak this signer's protocol"},
		{code: pairing.ErrorIdentityMismatch, hint: "does not recognise this signer"},
	} {
		code, hint := tc.code, tc.hint

		t.Run(code.String(), func(t *testing.T) {
			logs := captureLogs(t)

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectMaybeSessions(t)

				self.start(t)

				stream := dialer.stream(t, 0)
				self.awaitHello(t, stream)
				stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameError, Error: &pairing.ProtocolError{Code: code}})

				self.redialed(t, 1)
				requireStillRunning(t, self)
				requireErrorLine(t, logs, hint)
			})
		})
	}
}

// A Hub repeating protocol errors this signer does not act on cannot buy a
// log line per frame: the lines are throttled on a plane of their own, and
// each names the numeric code and the frame kind and nothing the Hub chose,
// not even the identifiers it put beside the code.
//
//nolint:paralleltest // swaps the global zerolog writer for each case.
func TestProtocolErrorsThisSignerDoesNotActOnAreLoggedWithinABudget(t *testing.T) {
	for _, code := range []pairing.ErrorCode{pairing.ErrorUnsupportedMessage, pairing.ErrorCode(99)} {
		t.Run(code.String(), func(t *testing.T) {
			logs := captureLogs(t)

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				self.expectSession(t)

				self.start(t)

				stream := dialer.stream(t, 0)
				self.handshake(t, stream)
				self.awaitStatus(t, announcementresponder.StatusConnected)

				attempt := ids.AttemptID(uuid.New())
				account := ids.AccountID(uuid.New())

				const sent = 40
				for range sent {
					stream.push(t, pairing.HubFrame{
						Kind:  pairing.HubFrameError,
						Error: &pairing.ProtocolError{Code: code, AttemptID: attempt, AccountID: account},
					})
				}

				// A heartbeat after them: once it is read, every error before it
				// was handled.
				stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameHeartbeat, Heartbeat: &pairing.Heartbeat{
					SignerID: self.identity.meta.SignerID, SessionGeneration: 8,
				}})
				synctest.Wait()
				require.Empty(t, stream.inbound)
				time.Sleep(5 * tick)

				wantCode := fmt.Sprintf(`"code":%d`, uint32(code))
				lines := 0

				for line := range strings.SplitSeq(logs.String(), "\n") {
					if !strings.Contains(line, wantCode) {
						continue
					}

					lines++

					require.Contains(t, line, `"frame":"error"`)
					require.NotContains(t, line, attempt.String(), "a peer identifier reached the log")
					require.NotContains(t, line, account.String(), "a peer identifier reached the log")
				}

				require.Positive(t, lines, "the code was not logged at all")
				require.Less(t, lines, sent, "every protocol error earned its own log line")
				requireStillRunning(t, self)
			})
		})
	}
}
