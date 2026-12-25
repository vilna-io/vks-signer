package signer_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The relay answers an envelope for an attempt this process does not run
// from the attempt's row: the ceremony attempt's first, then the self-test
// of a transfer try's.

// rowsOf is one store of attempt rows, counting its reads.
type rowsOf struct {
	mu    sync.Mutex
	rows  map[ids.AttemptID]*account.Attempt
	reads int
}

func newRowsOf(rows ...*account.Attempt) *rowsOf {
	held := &rowsOf{mu: sync.Mutex{}, rows: make(map[ids.AttemptID]*account.Attempt), reads: 0}
	for _, row := range rows {
		held.rows[row.AttemptID] = row
	}

	return held
}

func (r *rowsOf) Attempt(_ context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.reads++
	row, found := r.rows[attemptID]

	return row, found, nil
}

func (r *rowsOf) readCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.reads
}

// noEnvelopes is a relay's envelope seam that no case here reaches: every
// envelope names an attempt this process does not run.
type noEnvelopes struct {
	workersannouncementresponder.Envelopes
}

// relayOver is a worker whose relay answers from ceremonies and selfTests
// joined as the composition root joins them.
func relayOver(
	ceremonies, selfTests *rowsOf,
) (*workersannouncementresponder.Worker, *workersannouncementresponder.Relay) {
	now := func() time.Time { return time.Date(2026, time.September, 2, 10, 0, 0, 0, time.UTC) }
	relay := workersannouncementresponder.NewRelay(
		noEnvelopes{},
		signer.AdoptedAttemptsForTest(ceremonies, selfTests),
		now,
	)

	//nolint:exhaustruct // an envelope for an attempt not run here reaches the relay and nothing else.
	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{Relay: relay, Now: now})

	return worker, relay
}

// envelopeFor is an envelope naming attemptID, as the wire carries it. It
// is answered before anything opens it, so it carries no ciphertext.
func envelopeFor(attemptID ids.AttemptID) pairing.Envelope {
	//nolint:exhaustruct // the fields a header names; no case here opens the envelope.
	header := envelope.Header{
		Version: envelope.HeaderVersion, ProtocolVersion: protocol.SignerProtocolV2,
		MessageID: uuid.New(), AccountID: uuid.New(), AccountManifestHash: "sha256:" + strings.Repeat("a", 64),
		KeyEpoch: 1, AttemptID: attemptID.UUID(), Suite: protocol.SuiteCBMPCEcdsaMPACv1,
		SenderSignerID: uuid.New(), RecipientSignerID: uuid.New(), Round: 1, Sequence: 1,
		CreatedAtUnixMs: 1, ExpiresAtUnixMs: 2,
	}

	//nolint:exhaustruct // no ciphertext: the envelope is answered before it is opened.
	return pairing.Envelope{
		HeaderCanonical: header.Canonical(), ProtocolVersion: header.ProtocolVersion,
		MessageID: ids.MessageID(header.MessageID), AccountID: ids.AccountID(header.AccountID),
		AccountManifestHash: []byte(header.AccountManifestHash), KeyEpoch: header.KeyEpoch,
		AttemptID: attemptID, Suite: header.Suite, SenderSignerID: ids.SignerID(header.SenderSignerID),
		RecipientSignerID: ids.SignerID(header.RecipientSignerID), Round: header.Round,
		Sequence: header.Sequence, IssuedAtUnixMs: header.CreatedAtUnixMs, ExpiresAtUnixMs: header.ExpiresAtUnixMs,
	}
}

func rowIn(state account.AttemptState) *account.Attempt {
	//nolint:exhaustruct // the relay reads a row's state and nothing else.
	return &account.Attempt{AttemptID: ids.AttemptID(uuid.New()), State: state}
}

// An envelope for a self-test of a try that lost its native state is
// answered as such, and one for an attempt with no row is not answered.
func TestTheRelayFindsATrySelfTestRow(t *testing.T) {
	t.Parallel()

	lost := rowIn(account.AttemptStateNativeStateLost)
	worker, _ := relayOver(newRowsOf(), newRowsOf(lost))

	frame, err := worker.Deliver(t.Context(), envelopeFor(lost.AttemptID))
	require.NoError(t, err)
	require.NotNil(t, frame, "a lost self-test of a try was not answered")
	require.Equal(t, pairing.ErrorNativeStateLost, frame.Error.Code)

	frame, err = worker.Deliver(t.Context(), envelopeFor(ids.AttemptID(uuid.New())))
	require.NoError(t, err)
	require.Nil(t, frame, "an attempt with no row was answered")
}

// A ceremony attempt's row is answered as it always was, and the self-tests
// are not read for it: a lost, an expired and a failed row get their codes,
// and a row that ended refuses a second run.
func TestTheCompositeAnswersCeremonyRowsAsBefore(t *testing.T) {
	t.Parallel()

	for _, ended := range []struct {
		state account.AttemptState
		code  pairing.ErrorCode
	}{
		{state: account.AttemptStateNativeStateLost, code: pairing.ErrorNativeStateLost},
		{state: account.AttemptStateExpired, code: pairing.ErrorAttemptExpired},
		{state: account.AttemptStateFailed, code: pairing.ErrorStaleAttempt},
	} {
		state, code := ended.state, ended.code
		row := rowIn(state)
		selfTests := newRowsOf()
		worker, relay := relayOver(newRowsOf(row), selfTests)

		frame, err := worker.Deliver(t.Context(), envelopeFor(row.AttemptID))
		require.NoError(t, err)
		require.NotNil(t, frame, "a %s ceremony row was not answered", state)
		require.Equal(t, code, frame.Error.Code, state)

		//nolint:exhaustruct // Open reads the row before anything else of the binding.
		_, err = relay.Open(t.Context(), mpc.AttemptBinding{AttemptID: row.AttemptID}, pairing.Roster{},
			ids.SignerID(uuid.New()))
		require.ErrorIs(t, err, workersannouncementresponder.ErrAttemptRowSettled, state)

		require.Zero(t, selfTests.readCount(), "the self-tests were read for a ceremony row")
	}

	worker, _ := relayOver(newRowsOf(), newRowsOf())

	frame, err := worker.Deliver(t.Context(), envelopeFor(ids.AttemptID(uuid.New())))
	require.NoError(t, err)
	require.Nil(t, frame, "an attempt with no row was answered")
}
