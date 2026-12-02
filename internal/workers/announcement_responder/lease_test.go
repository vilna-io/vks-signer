package announcement_responder_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Inspect computed deadlines directly so native-thread contention cannot turn
// renewal-boundary tests into timing-dependent failures.

// openLeaseTestAttempt opens one live attempt of the given kind, against an
// empty roster: ExtendLease never touches an envelope or a peer, so nothing
// here needs one.
func openLeaseTestAttempt(
	t *testing.T, h *harness, accountID ids.AccountID, attemptID ids.AttemptID,
	kind account.AttemptKind, originalUnixMs int64,
) {
	t.Helper()

	// AccountManifestHash and Suite stay zero: ExtendLease never reads them,
	// and nothing in these cases admits an envelope, which is the only path
	// that would.
	binding := mpc.AttemptBinding{
		AttemptID:       attemptID,
		AccountID:       accountID,
		KeyEpoch:        0,
		Kind:            kind,
		ExpiresAtUnixMs: originalUnixMs,
	}

	// Consume only the initial Open lookup. Later expectations must answer the
	// renewal's own row read rather than being shadowed by a catch-all.
	h.ceremonies.EXPECT().Attempt(mock.Anything, attemptID).Return(nil, nil).Once()

	opened, err := h.relay.Open(t.Context(), binding, pairing.Roster{}, ids.SignerIDFromUUID(uuid.New()))
	require.NoError(t, err)
	t.Cleanup(opened.Release)
}

// A renewal inside the parent window keeps its announced deadline.
func TestExtendLeaseMovesTheLeaseToTheAnnouncedTermWithinTheParentWindow(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)
	accountID := ids.AccountIDFromUUID(sample.accountID)
	attemptID := ids.AttemptIDFromUUID(uuid.New())

	now := testNow()
	originalMs := now.Add(time.Minute).UnixMilli()
	announcedMs := now.Add(10 * time.Minute).UnixMilli()
	parentMs := now.Add(time.Hour).UnixMilli() // far beyond the announced term: not the binding constraint here.

	openLeaseTestAttempt(t, h, accountID, attemptID, account.AttemptKindDKG, originalMs)

	row := sample.attemptRow(attemptID, account.AttemptKindDKG, account.AttemptStateRunning)
	row.ExpiresAt = time.UnixMilli(originalMs).UTC()
	h.ceremonies.EXPECT().Attempt(mock.Anything, attemptID).Return(row, nil).Once()

	acct := sample.accountRow(account.StateProvisioning)
	acct.Manifest.ExpiresAtUnixMs = parentMs
	h.accounts.value = acct

	require.NoError(t, h.worker.ExtendLease(t.Context(), attemptID, announcedMs))

	deadline, live := h.relay.DeadlineUnixMsForTest(attemptID)
	require.True(t, live, "the attempt this test opened is no longer registered")
	require.Equal(t, announcedMs, deadline, "the lease did not move to the announced term")
}

// A renewal cannot extend an attempt beyond its parent's validity window.
func TestExtendLeaseCapsAnAnnouncedTermAtTheParentWindow(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)
	accountID := ids.AccountIDFromUUID(sample.accountID)
	attemptID := ids.AttemptIDFromUUID(uuid.New())

	now := testNow()
	originalMs := now.Add(time.Minute).UnixMilli()
	parentMs := now.Add(10 * time.Minute).UnixMilli()
	announcedMs := now.Add(24 * time.Hour).UnixMilli() // the Hub asks for far more than the parent allows.

	openLeaseTestAttempt(t, h, accountID, attemptID, account.AttemptKindDKG, originalMs)

	row := sample.attemptRow(attemptID, account.AttemptKindDKG, account.AttemptStateRunning)
	row.ExpiresAt = time.UnixMilli(originalMs).UTC()
	h.ceremonies.EXPECT().Attempt(mock.Anything, attemptID).Return(row, nil).Once()

	acct := sample.accountRow(account.StateProvisioning)
	acct.Manifest.ExpiresAtUnixMs = parentMs
	h.accounts.value = acct

	require.NoError(t, h.worker.ExtendLease(t.Context(), attemptID, announcedMs))

	deadline, live := h.relay.DeadlineUnixMsForTest(attemptID)
	require.True(t, live, "the attempt this test opened is no longer registered")
	require.Equal(t, parentMs, deadline,
		"the lease moved past the account manifest's own window, toward the Hub's announced term")
}

// TestExtendLeaseReadsTheParentWindowFromTheSigningAttemptsOwnStoredIntent is
// parentWindow's other branch: a signing attempt's cap is the intent's own
// window, decoded from the row's stored RequestBytes rather than read
// through the Accounts port at all. Covering it separately matters because
// the two branches share nothing but their caller -- a DKG/activation
// fixture proves nothing about whether the intent decode path even compiles
// against a real stored intent.
func TestExtendLeaseReadsTheParentWindowFromTheSigningAttemptsOwnStoredIntent(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)
	accountID := ids.AccountIDFromUUID(sample.accountID)
	attemptID := ids.AttemptIDFromUUID(uuid.New())

	now := testNow()
	originalMs := now.Add(time.Minute).UnixMilli()
	announcedMs := now.Add(10 * time.Minute).UnixMilli()

	openLeaseTestAttempt(t, h, accountID, attemptID, account.AttemptKindSigning, originalMs)

	intent := sample.intent()
	intent.ExpiresAtUnixMs = now.Add(time.Hour).UnixMilli() // generous: not the binding constraint here.

	row := sample.attemptRow(attemptID, account.AttemptKindSigning, account.AttemptStateRunning)
	row.ExpiresAt = time.UnixMilli(originalMs).UTC()
	row.RequestBytes = intent.Canonical()
	h.ceremonies.EXPECT().Attempt(mock.Anything, attemptID).Return(row, nil).Once()

	require.NoError(t, h.worker.ExtendLease(t.Context(), attemptID, announcedMs))

	deadline, live := h.relay.DeadlineUnixMsForTest(attemptID)
	require.True(t, live, "the attempt this test opened is no longer registered")
	require.Equal(t, announcedMs, deadline,
		"the lease did not move to the announced term the signing attempt's own intent allows")
}

// A fresh admission after reconnect renews an already running attempt before
// dispatch. The intentionally unsupported control class isolates this step.
func TestAnnounceExtendsALiveAttemptsLeaseOnFreshAdmission(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)
	accountID := ids.AccountIDFromUUID(sample.accountID)
	attemptID := ids.AttemptIDFromUUID(uuid.New())

	now := testNow()
	originalMs := now.Add(time.Minute).UnixMilli()
	announcedMs := now.Add(10 * time.Minute).UnixMilli()
	parentMs := now.Add(time.Hour).UnixMilli()

	openLeaseTestAttempt(t, h, accountID, attemptID, account.AttemptKindDKG, originalMs)

	row := sample.attemptRow(attemptID, account.AttemptKindDKG, account.AttemptStateRunning)
	row.ExpiresAt = time.UnixMilli(originalMs).UTC()
	h.ceremonies.EXPECT().Attempt(mock.Anything, attemptID).Return(row, nil).Once()

	acct := sample.accountRow(account.StateProvisioning)
	acct.Manifest.ExpiresAtUnixMs = parentMs
	h.accounts.value = acct

	// The runtime's own accessor: what a reconnecting session's fresh
	// control lane holds for this attempt, exactly as live.HeldFor reads it
	// in production.
	var live pairing.Deadline = func(id ids.AttemptID) (int64, bool) {
		if id != attemptID {
			return 0, false
		}

		return announcedMs, true
	}

	control := pairing.Control{AttemptID: attemptID}

	_, _ = h.worker.Announce(t.Context(), control, live)

	deadline, liveNow := h.relay.DeadlineUnixMsForTest(attemptID)
	require.True(t, liveNow, "the attempt this test opened is no longer registered")
	require.Equal(t, announcedMs, deadline,
		"Announce did not extend a live attempt's lease on a freshly admitted control")
}
