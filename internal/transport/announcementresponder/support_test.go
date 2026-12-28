package announcementresponder_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// refusalShape is a Hub's refusal of one hello: the body it signs, the key it
// signs with, and what changes on the way. Each hostile case changes exactly
// one of them on a conforming shape.
type refusalShape struct {
	body    support.Refusal
	signing identity.PrivateKey
	tamper  func(*pairing.UpdateRequired)
}

// refusal is the conforming shape: this Hub, this signer, and the nonce of the
// hello it refuses.
func (h hubKeys) refusal(signerID ids.SignerID, nonce []byte) refusalShape {
	return refusalShape{
		body: support.Refusal{
			Version:           support.RefusalVersion,
			HubID:             h.id.UUID(),
			SignerID:          signerID.UUID(),
			HelloNonce:        nonce,
			MinimumRelease:    support.Release{Major: 0, Minor: 11, Patch: 0},
			Reason:            support.ReasonLineExpired,
			Detail:            "line 0.10 is past its end of support",
			SentAtUnixMs:      time.Now().UnixMilli(),
			IdentitySignature: nil,
		},
		signing: h.private,
		tamper:  nil,
	}
}

// frame renders the shape into the frame a Hub would send. It signs without
// Validate on purpose: a hostile Hub signs whatever it likes.
func (s refusalShape) frame(t *testing.T) pairing.HubFrame {
	t.Helper()

	signature, err := identity.Sign(s.signing, canonical.DomainSupportRefusal, s.body.Canonical())
	require.NoError(t, err)

	refusal := pairing.UpdateRequired{
		HubID:             ids.HubID(s.body.HubID),
		SignerID:          ids.SignerID(s.body.SignerID),
		HelloNonce:        s.body.HelloNonce,
		MinimumRelease:    s.body.MinimumRelease,
		Reason:            s.body.Reason,
		Detail:            s.body.Detail,
		SentAtUnixMs:      s.body.SentAtUnixMs,
		IdentitySignature: signature,
	}

	if s.tamper != nil {
		s.tamper(&refusal)
	}

	return pairing.HubFrame{Kind: pairing.HubFrameUpdateRequired, UpdateRequired: &refusal}
}

// The Hub's answer to an accepted hello is recorded, with the announcement it
// answered, before the session counts as connected: the API process reads it
// from there, and a session that served first could leave an earlier refusal
// on display.
func TestAnAcceptedHelloRecordsTheHubsAnswerBeforeServing(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		attached := self.expectSession(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.awaitHello(t, stream)

		shape := self.hub.hello(self.identity.meta.SignerID, hello.HubNonce)
		shape.hubRelease = support.Release{Major: 1, Minor: 4, Patch: 0}
		shape.status = support.Status{
			State:                support.StateUpdateAvailable,
			LatestRelease:        support.Release{Major: 0, Minor: 11, Patch: 3},
			SupportedUntilUnixMs: 1_800_000_000_000,
			UpdateRequired:       true,
			Reason:               support.ReasonPatchRequired,
			Detail:               "apply 0.10.3",
		}
		stream.push(t, helloFrame(shape.sign(t)))

		self.awaitStatus(t, announcementresponder.StatusConnected)

		// Read without waiting: CONNECTED is published after the record.
		records := self.support.recorded()
		require.Len(t, records, 1)
		require.Equal(t, self.hub.id, records[0].hubID)
		require.Equal(t, testAnnouncement(), records[0].announcement)
		require.Nil(t, records[0].answer.Refusal)
		require.Equal(t, &pairing.SupportAdmission{HubRelease: shape.hubRelease, Status: shape.status},
			records[0].answer.Admission)
		require.False(t, records[0].answer.ObservedAt.IsZero())

		takeSettled(t, attached, "the connected session never started serving")
	})
}

// The record is for the operator; the session is the signer's work. A record
// that fails is logged and the session serves anyway.
func TestASupportRecordThatFailsDoesNotEndTheSession(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectSession(t)
		self.support.fail(errors.New("the database is away"))

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		// Heartbeats are the session serving; a few of them is a session that
		// outlived its failed record.
		time.Sleep(3 * self.config.HeartbeatInterval)
		synctest.Wait()
		require.GreaterOrEqual(t, heartbeatsOn(stream), 3,
			"the session stopped serving after its support record failed")
		require.Equal(t, 1, dialer.callCount(), "a failed support record ended the session")
		require.Empty(t, self.support.recorded())
	})
}

// A refusal that verifies is recorded, the process stays up, and the next
// attempt waits the refused interval rather than the reconnect backoff: the
// release does not change while the process runs, so asking again at the
// reconnect pace would only collect the same answer. It is logged once at
// Info with the minimum release and the reason.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAVerifiedRefusalIsRecordedAndRetriedAfterTheRefusedInterval(t *testing.T) {
	var logs syncBuffer

	previous := log.Logger
	log.Logger = zerolog.New(&logs)

	t.Cleanup(func() { log.Logger = previous })

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.awaitHello(t, stream)

		shape := self.hub.refusal(self.identity.meta.SignerID, hello.HubNonce)
		stream.push(t, shape.frame(t))

		synctest.Wait()

		records := self.support.recorded()
		require.Len(t, records, 1)
		require.Equal(t, self.hub.id, records[0].hubID)
		require.Equal(t, testAnnouncement(), records[0].announcement)
		require.Nil(t, records[0].answer.Admission)
		require.Equal(t, &pairing.SupportRefusal{
			MinimumRelease: shape.body.MinimumRelease,
			Reason:         shape.body.Reason,
			Detail:         shape.body.Detail,
		}, records[0].answer.Refusal)

		require.True(t, stream.isClosed(), "the refused attempt's stream is still open")
		require.Equal(t, announcementresponder.StatusBackoff, self.supervisor.Status())

		// The ordinary backoff here is two ticks. One millisecond short of the
		// refused interval, nothing has dialled again.
		time.Sleep(self.config.HubRefusedRetry - time.Millisecond)
		synctest.Wait()
		require.Equal(t, 1, dialer.callCount(), "a refused signer reconnected before the refused interval")

		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.Equal(t, 2, dialer.callCount(), "a refused signer did not try again after the refused interval")

		select {
		case err := <-self.outcome:
			t.Fatalf("a verified refusal ended the process: %v", err)
		default:
		}

		require.Zero(t, self.withdrawn.Load(), "a verified refusal withdrew readiness")
	})

	lines := refusalLines(t, logs.String())
	require.Len(t, lines, 1, "a refused attempt is logged once")
	require.Equal(t, "info", lines[0]["level"])
	require.Equal(t, "0.11.0", lines[0]["minimum_release"])
	require.Equal(t, "line_expired", lines[0]["reason"])
}

// The record is information for the operator, not the decision: a verified
// refusal whose record fails still waits the refused interval, because the
// Hub's answer is the same whether or not it could be written down.
func TestARefusalWhoseRecordFailsStillWaitsTheRefusedInterval(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.support.fail(errors.New("the database is away"))

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.awaitHello(t, stream)
		stream.push(t, self.hub.refusal(self.identity.meta.SignerID, hello.HubNonce).frame(t))

		synctest.Wait()
		require.Empty(t, self.support.recorded())

		time.Sleep(self.config.HubRefusedRetry - time.Millisecond)
		synctest.Wait()
		require.Equal(t, 1, dialer.callCount(), "a refusal that failed to record was retried at the reconnect pace")

		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.Equal(t, 2, dialer.callCount(), "a refused signer did not try again after the refused interval")
		requireStillRunning(t, self)
	})
}

// After a refusal, the next attempt the Hub accepts records its admission
// over the refusal: what the API shows is the Hub's latest answer, never the
// stale refusal.
func TestAnAdmissionAfterARefusalIsWhatStaysRecorded(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		hello := self.awaitHello(t, stream)
		stream.push(t, self.hub.refusal(self.identity.meta.SignerID, hello.HubNonce).frame(t))

		synctest.Wait()
		time.Sleep(self.config.HubRefusedRetry)

		self.handshake(t, self.redialed(t, 1))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		records := self.support.recorded()
		require.Len(t, records, 2)
		require.NotNil(t, records[0].answer.Refusal)
		require.Nil(t, records[1].answer.Refusal)
		require.NotNil(t, records[1].answer.Admission, "the last recorded answer is not the admission")

		require.NoError(t, self.stop(t))
	})
}

// refusalLines returns every log record that reports a verified refusal.
func refusalLines(t *testing.T, logs string) []map[string]any {
	t.Helper()

	var lines []map[string]any

	for line := range strings.SplitSeq(logs, "\n") {
		if !strings.Contains(line, `"minimum_release"`) {
			continue
		}

		var record map[string]any

		require.NoError(t, json.Unmarshal([]byte(line), &record))

		lines = append(lines, record)
	}

	return lines
}

// A refusal is acted on only if it is the paired Hub's answer to this very
// hello. Anything else -- another key, no signature, another signer, another
// Hub, another hello, content the refusal format forbids, a frame the adapter
// could not read -- is one failed attempt: nothing is recorded, the signer
// reconnects at the ordinary backoff, and the process stays up. The refused
// interval in this suite is an hour, so a forged refusal taken for a real one
// would never reconnect inside the ordinary backoff below.
func TestARefusalThatDoesNotVerifyIsAnOrdinaryFailedAttempt(t *testing.T) {
	t.Parallel()

	_, otherKey, err := identity.Generate(rand.Reader)
	require.NoError(t, err)

	cases := []struct {
		name   string
		mutate func(*refusalShape)
	}{
		{name: "signed by another key", mutate: func(s *refusalShape) { s.signing = otherKey }},
		{name: "unsigned", mutate: func(s *refusalShape) {
			s.tamper = func(r *pairing.UpdateRequired) { r.IdentitySignature = nil }
		}},
		{name: "signed for another signer", mutate: func(s *refusalShape) { s.body.SignerID = uuid.New() }},
		{name: "naming another signer", mutate: func(s *refusalShape) {
			s.tamper = func(r *pairing.UpdateRequired) { r.SignerID = ids.SignerID(uuid.New()) }
		}},
		{name: "signed for another hub", mutate: func(s *refusalShape) { s.body.HubID = uuid.New() }},
		{name: "naming another hub", mutate: func(s *refusalShape) {
			s.tamper = func(r *pairing.UpdateRequired) { r.HubID = oneByteOff(r.HubID) }
		}},
		{name: "answering another hello", mutate: func(s *refusalShape) {
			s.body.HelloNonce = bytes.Repeat([]byte{0xa5}, 32)
		}},
		{name: "carrying no reason", mutate: func(s *refusalShape) { s.body.Reason = support.ReasonNone }},
		{name: "requiring release 0.0.0", mutate: func(s *refusalShape) { s.body.MinimumRelease = support.Release{} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()

				self.start(t)

				stream := dialer.stream(t, 0)
				hello := self.awaitHello(t, stream)

				shape := self.hub.refusal(self.identity.meta.SignerID, hello.HubNonce)
				tc.mutate(&shape)
				stream.push(t, shape.frame(t))

				requireOrdinaryFailure(t, self, dialer)
			})
		})
	}

	t.Run("that the adapter could not read", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			dialer := alwaysOpens()
			self := newHarness(t, dialer, nil)
			self.pairings.appear()

			self.start(t)

			stream := dialer.stream(t, 0)
			self.awaitHello(t, stream)

			stream.failNextRead(pairing.HubFrame{Kind: pairing.HubFrameUpdateRequired},
				werr.Wrapf(pairing.ErrUndecodableFrame, "the Hub's refusal violates the protobuf contract"))

			requireOrdinaryFailure(t, self, dialer)
		})
	})
}

// requireOrdinaryFailure asserts what an unverified refusal leaves behind: a
// reconnect at the ordinary pace, nothing recorded, and a process still up.
func requireOrdinaryFailure(t *testing.T, self *harness, dialer *fakeDialer) {
	t.Helper()

	// The ordinary backoff is at most BackoffMax; the refused interval is an
	// hour.
	time.Sleep(self.config.BackoffMax)
	synctest.Wait()
	require.GreaterOrEqual(t, dialer.callCount(), 2, "an unverified refusal was not retried at the ordinary backoff")
	require.Empty(t, self.support.recorded(), "an unverified refusal was recorded")

	select {
	case err := <-self.outcome:
		t.Fatalf("an unverified refusal ended the process: %v", err)
	default:
	}
}

// A support state this build does not name -- one a later contract added, or
// the zero value no Hub may send -- is read as unknown. The hello still
// verifies over the values as received, the session is established, and the
// answer is recorded with the state as it came, for the storage to show as
// unknown.
func TestASupportStateThisBuildDoesNotNameIsReadAsUnknown(t *testing.T) {
	t.Parallel()

	for name, state := range map[string]support.State{
		"a later state":  support.State(7),
		"the zero state": 0,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				dialer := alwaysOpens()
				self := newHarness(t, dialer, nil)
				self.pairings.appear()
				attached := self.expectSession(t)

				self.start(t)

				stream := dialer.stream(t, 0)
				hello := self.awaitHello(t, stream)

				shape := self.hub.hello(self.identity.meta.SignerID, hello.HubNonce)
				shape.status.State = state
				stream.push(t, helloFrame(shape.sign(t)))

				self.awaitStatus(t, announcementresponder.StatusConnected)

				records := self.support.recorded()
				require.Len(t, records, 1)
				require.NotNil(t, records[0].answer.Admission)
				require.Equal(t, state, records[0].answer.Admission.Status.State)
				takeSettled(t, attached, "the connected session never started serving")
				requireStillRunning(t, self)
			})
		})
	}
}

// A refusal is only ever the answer to a hello. Inside an established session
// it is a frame that may only come during the handshake, and it is treated as
// a second hello is: the session ends, the process does not, and nothing
// about it is recorded.
func TestARefusalInsideAnEstablishedSessionIsNotActedOn(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		send func(t *testing.T, self *harness, stream *fakeStream, hello pairing.SignerHello)
	}{
		{
			name: "one that verifies",
			send: func(t *testing.T, self *harness, stream *fakeStream, hello pairing.SignerHello) {
				t.Helper()

				stream.push(t, self.hub.refusal(self.identity.meta.SignerID, hello.HubNonce).frame(t))
			},
		},
		{
			name: "one the adapter could not read",
			send: func(t *testing.T, _ *harness, stream *fakeStream, _ pairing.SignerHello) {
				t.Helper()

				stream.failNextRead(pairing.HubFrame{Kind: pairing.HubFrameUpdateRequired},
					werr.Wrapf(pairing.ErrUndecodableFrame, "the Hub's refusal violates the protobuf contract"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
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

				tc.send(t, self, stream, hello)

				// The next attempt is the evidence the session ended; the
				// refused interval in this suite is an hour, so a refusal taken
				// for a real one would not reconnect inside the backoff.
				self.redialed(t, 1)
				requireStillRunning(t, self)

				records := self.support.recorded()
				require.Len(t, records, 1, "a refusal inside a session was recorded")
				require.NotNil(t, records[0].answer.Admission)
			})
		})
	}
}
