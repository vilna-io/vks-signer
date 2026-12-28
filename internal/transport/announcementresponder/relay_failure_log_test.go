package announcementresponder_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

const deliveryFailureMessage = "relay delivery failed, leaving it unacknowledged"

// deliveryFailureLevels returns the level of every record the delivery failure
// line wrote.
func deliveryFailureLevels(t *testing.T, logs string) []string {
	t.Helper()

	var levels []string

	for line := range strings.SplitSeq(logs, "\n") {
		if !strings.Contains(line, deliveryFailureMessage) {
			continue
		}

		var record struct {
			Level string `json:"level"`
		}

		require.NoError(t, json.Unmarshal([]byte(line), &record))

		levels = append(levels, record.Level)
	}

	return levels
}

// A Hub that closes the stream while an envelope is being handled interrupts
// the handler: its storage read fails with the cancelled session context. That
// is an ordinary reconnect -- the envelope stays due on the Hub -- so it must
// not read as an error-level storage failure.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAHubClosingTheStreamDuringEnvelopeHandlingIsNotAnError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs syncBuffer

		previous := log.Logger
		log.Logger = zerolog.New(&logs)

		t.Cleanup(func() { log.Logger = previous })

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		envelope := pairing.Envelope{MessageID: ids.MessageID(uuid.New()), Sequence: 1}
		delivered := make(chan struct{})
		returned := make(chan struct{})

		self.mpc.EXPECT().Deliver(mock.Anything, envelope).
			Run(func(ctx context.Context, _ pairing.Envelope) {
				close(delivered)
				<-ctx.Done()
			}).
			RunAndReturn(func(ctx context.Context, _ pairing.Envelope) (*pairing.SignerFrame, error) {
				defer close(returned)

				return nil, errors.Join(errorz.StorageFailure, ctx.Err())
			}).Once()

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &envelope})
		takeSettled(t, delivered, "the envelope was never delivered")

		require.NoError(t, stream.Close())
		takeSettled(t, returned, "the handler was never interrupted by the closing stream")

		require.NoError(t, self.stop(t))

		require.Equal(t, []string{"debug"}, deliveryFailureLevels(t, logs.String()),
			"a stream closing under a handler was logged above debug")
	})
}

// A storage failure that is not the session ending is still an error: the
// classification must not swallow a database that is actually failing.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestAStorageFailureDuringEnvelopeHandlingIsStillAnError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs syncBuffer

		previous := log.Logger
		log.Logger = zerolog.New(&logs)

		t.Cleanup(func() { log.Logger = previous })

		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		envelope := pairing.Envelope{MessageID: ids.MessageID(uuid.New()), Sequence: 1}
		delivered := make(chan struct{})

		self.mpc.EXPECT().Deliver(mock.Anything, envelope).
			Run(func(context.Context, pairing.Envelope) { close(delivered) }).
			Return(nil, errors.Join(errorz.StorageFailure, errors.New("connection refused"))).Once()

		self.start(t)

		stream := dialer.stream(t, 0)
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		stream.push(t, pairing.HubFrame{Kind: pairing.HubFrameEnvelope, Envelope: &envelope})
		takeSettled(t, delivered, "the envelope was never delivered")

		requireSettled(t, func() bool {
			return len(deliveryFailureLevels(t, logs.String())) > 0
		}, "a failing database was not logged")

		require.NoError(t, self.stop(t))

		require.Equal(t, []string{"error"}, deliveryFailureLevels(t, logs.String()))
	})
}
