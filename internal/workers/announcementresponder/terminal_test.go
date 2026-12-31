package announcementresponder_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The native-execution classification table (terminal.go's
// classifyExecution), exercised through the real DKG handler rather than
// called directly: what matters is that the ANSWER and the ROW failure a
// failed attempt earns are the ones the table fixes, not that some internal
// function returns the right enum value in isolation.

// A permanent local refusal -- a suite this build cannot run, a manifest
// mismatch, unusable material -- is refused attempt_failed and the row is
// FAILED under library_failed: this node may never take a replacement for it.
func TestPermanentExecutionFailuresAreALibraryFailure(t *testing.T) {
	t.Parallel()

	cases := map[string]error{
		"a suite this build does not implement": mpc.ErrSuiteUnsupported,
		"a manifest that does not match":        mpc.ErrManifestMismatch,
		"material that may not be used":         mpc.ErrMaterialUnusable,
		"an access rule that authorizes no one": mpc.ErrAccessRuleInvalid,
	}

	for name, sentinel := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self := newHarness(t)
			sample := newFixture(t)
			withAcceptedVault(self, sample)

			attempt := attemptID(t)
			self.accounts.value = sample.accountRow(account.StateProvisioning)
			self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
			self.runDKG(t, workersannouncementresponder.DKGResult{}, errWrap(sentinel))
			begin := self.begin(t)
			failed := self.fail(t, true, nil)

			frame := self.announce(t, sample.accountManifestControl(attempt))

			requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
			waittest.Within(t, begin, recordWait, "the attempt was never begun")
			row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
			require.Equal(t, account.AttemptStateFailed, row.state)
			require.Equal(t, account.AttemptFailureLibraryFailed, row.failure)
		})
	}
}

// A key that disagrees with the one it must equal is public_key_mismatch.
func TestAKeyMismatchDuringExecutionIsAPublicKeyMismatch(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
	self.runDKG(t, workersannouncementresponder.DKGResult{}, errWrap(errorz.CeremonyPublicKeyMismatch))
	begin := self.begin(t)
	failed := self.fail(t, true, nil)

	frame := self.announce(t, sample.accountManifestControl(attempt))

	requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
	waittest.Within(t, begin, recordWait, "the attempt was never begun")
	row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
	require.Equal(t, account.AttemptStateFailed, row.state)
	require.Equal(t, account.AttemptFailurePublicKeyMismatch, row.failure)
}

// Signer bundles that do not match the vault version the attempt runs under
// are roster_untrusted, whichever other classification travels beside them.
func TestAnUntrustedRosterDuringExecutionIsRosterUntrusted(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
	self.runDKG(t, workersannouncementresponder.DKGResult{},
		errWrap(errors.Join(pairing.ErrRosterUntrusted, errorz.CeremonyPublicKeyMismatch)))
	begin := self.begin(t)
	failed := self.fail(t, true, nil)

	frame := self.announce(t, sample.accountManifestControl(attempt))

	requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
	waittest.Within(t, begin, recordWait, "the attempt was never begun")
	row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
	require.Equal(t, account.AttemptStateFailed, row.state)
	require.Equal(t, account.AttemptFailureRosterUntrusted, row.failure)
}

// An unclassified failure -- a backend error, an aborted or unfinished
// computation -- is native_state_lost: a failure a replacement attempt may
// follow while the immutable parent is still valid.
func TestAnUnclassifiedExecutionFailureIsNativeStateLost(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
	self.runDKG(t, workersannouncementresponder.DKGResult{}, errors.New("the backend fell over"))
	begin := self.begin(t)
	failed := self.fail(t, true, nil)

	frame := self.announce(t, sample.accountManifestControl(attempt))

	requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
	waittest.Within(t, begin, recordWait, "the attempt was never begun")
	row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
	require.Equal(t, account.AttemptStateNativeStateLost, row.state)
	require.Equal(t, account.AttemptFailureNativeStateLost, row.failure)
}

// Directory failures before registration leave the control due for reconnection;
// they must not record a permanent native failure.
func TestClassifyExecutionLeavesAnAttemptAliveWhenTheDirectoryCannotAnswer(t *testing.T) {
	t.Parallel()

	cases := map[string]error{
		"no Hub session is attached at all (ErrNoHubSession)":                                         workersannouncementresponder.ErrNoHubSession,
		"a session is attached but the connection under it is dead (pairing.ErrDirectoryUnreachable)": pairing.ErrDirectoryUnreachable,
	}

	for name, sentinel := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self := newHarness(t)
			sample := newFixture(t)
			withAcceptedVault(self, sample)

			attempt := attemptID(t)
			self.accounts.value = sample.accountRow(account.StateProvisioning)
			self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
			self.runDKG(t, workersannouncementresponder.DKGResult{}, errWrap(sentinel))
			begin := self.begin(t)

			// No Fail expectation is armed: an unexpected call fails the test
			// by name, which is how the mock spells "the row was closed
			// while the control was still due" -- the defect this fix
			// closes.
			frame, announceErr := self.worker.Announce(t.Context(), sample.accountManifestControl(attempt), nil)

			require.ErrorIs(
				t,
				announceErr,
				sentinel,
				"a resolve that could not reach the Hub reached the default classification instead of leaving the row due",
			)
			require.Nil(t, frame, "a refusal frame was sent for a control that should have been left due")
			waittest.Within(t, begin, recordWait, "the attempt was never begun")
		})
	}
}

// A row settled by a sibling reaction must not receive a second terminal outcome.
// Even when execution returns a reservation with this refusal, the caller must
// release it rather than leave the registry slot busy.
func TestAnAttemptRowSettledDuringExecutionLeavesTheControlDueAndFreesTheSlot(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

	binding := mpc.AttemptBinding{
		AttemptID:           attempt,
		AccountID:           ids.AccountID(sample.accountID),
		AccountManifestHash: sample.accountM.Hash(),
		KeyEpoch:            0,
		Suite:               sample.suite,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	// Exercise the execution refusal while allowing the registry's row read.
	self.ceremonies.EXPECT().Attempt(mock.Anything, mock.Anything).Return(nil, false, nil).Maybe()

	opened, err := self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the fixture's own registration must succeed")

	self.runDKGWithRelease(t, workersannouncementresponder.DKGResult{}, opened.Release,
		errWrap(workersannouncementresponder.ErrAttemptRowSettled))
	begin := self.begin(t)

	// No Fail expectation is armed: an unexpected call fails the test by
	// name, exactly as the resolve-side leave-alive test above.
	frame, announceErr := self.worker.Announce(t.Context(), sample.accountManifestControl(attempt), nil)

	require.ErrorIs(t, announceErr, workersannouncementresponder.ErrAttemptRowSettled,
		"a stale-row refusal reached the default classification instead of leaving the row due")
	require.Nil(t, frame, "a refusal frame was sent for a control that should have been left due")
	waittest.Within(t, begin, recordWait, "the attempt was never begun")

	// Retryable refusal must release any reservation it acquired.
	_, err = self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err,
		"a stale-row refusal left the registry slot busy forever instead of freeing it")
}

// Repeatable failures must release any reservation returned by execution.
// Storage failures can occur after registration during sealing or attestation.
// Verify release by reopening the actual slot, not by counting mock calls.
func TestARepeatableExecutionFailureFreesWhateverRegistrationItCarries(t *testing.T) {
	t.Parallel()

	cases := map[string]error{
		"the attempt is already running (ErrJobBusy)":                  workersannouncementresponder.ErrJobBusy,
		"this process is shutting down (ErrRelayStopped)":              workersannouncementresponder.ErrRelayStopped,
		"a repository call did not answer (errorz.StorageFailure)":     errorz.StorageFailure,
		"no Hub session is attached (ErrNoHubSession)":                 workersannouncementresponder.ErrNoHubSession,
		"the Hub connection is dead (pairing.ErrDirectoryUnreachable)": pairing.ErrDirectoryUnreachable,
	}

	for name, sentinel := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self := newHarness(t)
			sample := newFixture(t)
			withAcceptedVault(self, sample)

			attempt := attemptID(t)
			self.accounts.value = sample.accountRow(account.StateProvisioning)
			self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

			binding := mpc.AttemptBinding{
				AttemptID:           attempt,
				AccountID:           ids.AccountID(sample.accountID),
				AccountManifestHash: sample.accountM.Hash(),
				KeyEpoch:            0,
				Suite:               sample.suite,
				Kind:                account.AttemptKindDKG,
				ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
			}

			// Allow the row read needed to create the reservation under test.
			self.ceremonies.EXPECT().Attempt(mock.Anything, mock.Anything).Return(nil, false, nil).Maybe()

			opened, err := self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
			require.NoError(t, err, "the fixture's own registration must succeed")

			self.runDKGWithRelease(t, workersannouncementresponder.DKGResult{}, opened.Release, errWrap(sentinel))
			begin := self.begin(t)

			// No Fail expectation is armed: a repeatable cause writes
			// nothing, exactly as the leave-alive tests above assert.
			_, announceErr := self.worker.Announce(t.Context(), sample.accountManifestControl(attempt), nil)
			require.ErrorIs(t, announceErr, sentinel)
			waittest.Within(t, begin, recordWait, "the attempt was never begun")

			// The same attempt must be able to register after retryable failure.
			_, err = self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
			require.NoError(t, err,
				"a repeatable failure left the registry slot busy forever instead of freeing it")
		})
	}
}

// Keep the registry slot busy while recording a classified failure, then release
// it after the write. Probe the reservation inside Fail to exercise that window.
func TestAClassifiedExecutionFailureFreesARealRegistration(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

	binding := mpc.AttemptBinding{
		AttemptID:           attempt,
		AccountID:           ids.AccountID(sample.accountID),
		AccountManifestHash: sample.accountM.Hash(),
		KeyEpoch:            0,
		Suite:               sample.suite,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	// Allow the row read needed to create the reservation under test.
	self.ceremonies.EXPECT().Attempt(mock.Anything, mock.Anything).Return(nil, false, nil).Maybe()

	opened, err := self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the fixture's own registration must succeed")

	self.runDKGWithRelease(t, workersannouncementresponder.DKGResult{}, opened.Release,
		errors.New("the backend fell over"))
	begin := self.begin(t)

	var probeErr error

	failed := make(chan terminalRow, 1)
	self.ceremonies.EXPECT().Fail(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(_ context.Context, _ ids.AttemptID, state account.AttemptState, failure account.AttemptFailure) {
			// Execution returned, but its terminal write is still in progress.
			_, probeErr = self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
			failed <- terminalRow{state: state, failure: failure}
		}).
		Return(true, nil).Once()

	frame := self.announce(t, sample.accountManifestControl(attempt))

	requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
	waittest.Within(t, begin, recordWait, "the attempt was never begun")
	row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
	require.Equal(t, account.AttemptStateNativeStateLost, row.state)

	require.ErrorIs(t, probeErr, workersannouncementresponder.ErrJobBusy,
		"a re-announcement landing between the classified failure and its own commit opened a second native run")

	// A completed terminal write must release the registry slot.
	_, err = self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err,
		"a classified failure left the registry slot busy after its terminal write committed")
}

// Other backend failures remain terminal; only the directory sentinels permit
// leaving the attempt live.
func TestBackendFailuresBesideAnUnreachableDirectoryAreStillNativeStateLost(t *testing.T) {
	t.Parallel()

	_, _, unimplementedErr := workersannouncementresponder.UnimplementedExecution{}.RunDKG(
		t.Context(), workersannouncementresponder.DKGRequest{})
	require.Error(t, unimplementedErr, "UnimplementedExecution.RunDKG answered success")

	// Classification depends on the wrapped sentinel, not error text.
	nilNilDefect := werr.Wrapf(errorz.BackendFailure, "a hostile value carrying only errorz.BackendFailure")

	// A non-transport gRPC refusal is an answer, not an unreachable directory.
	hubAnsweredOnResolve := werr.Wrapf(
		werr.Wrapf(
			status.Error(codes.NotFound, "no such signer"),
			"resolving 2 signer bundle(s) from the Hub",
		),
		"resolving this attempt's participants",
	)

	cases := map[string]error{
		"no MPC backend is composed (UnimplementedExecution)":                       unimplementedErr,
		"adoption produced neither a row nor a reason (the (nil, nil) defect)":      nilNilDefect,
		"the Hub answered a resolve with a refusal, not a dead connection (Р-S4-6)": hubAnsweredOnResolve,
	}

	for name, cause := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self := newHarness(t)
			sample := newFixture(t)
			withAcceptedVault(self, sample)

			attempt := attemptID(t)
			self.accounts.value = sample.accountRow(account.StateProvisioning)
			self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
			self.runDKG(t, workersannouncementresponder.DKGResult{}, cause)
			begin := self.begin(t)
			failed := self.fail(t, true, nil)

			frame := self.announce(t, sample.accountManifestControl(attempt))

			requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
			waittest.Within(t, begin, recordWait, "the attempt was never begun")
			row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
			require.Equal(t, account.AttemptStateNativeStateLost, row.state)
			require.Equal(t, account.AttemptFailureNativeStateLost, row.failure)
		})
	}
}

// A chain-ID mismatch is permanent: preparation refuses it before sending.
// Persist library_failed rather than leaving the attempt live.
func TestATransactionIntentInvalidFailureDuringSigningIsALibraryFailure(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	approved := sample.transactionRow(transactiondomain.StateApproved)
	self.willGet(t, approved)

	attempt := attemptID(t)
	self.adoptSigning(t, pendingSigningAttempt(attempt, approved), nil)
	self.runSigning(t, workersannouncementresponder.SigningResult{}, errWrap(transactiondomain.ErrIntentInvalid))
	begun := self.beginSigning(t)
	failed := self.failSigning(t, true, nil)

	frame := self.announce(t, sample.signingControl(attempt))

	requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
	waittest.Within(t, begun, recordWait, "the attempt was never begun")
	row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
	require.Equal(t, account.AttemptStateFailed, row.state)
	require.Equal(t, account.AttemptFailureLibraryFailed, row.failure)
}

// Terminal-state recording must survive cancellation of the execution context.
// A dying session and a failing attempt can coincide; using that canceled
// context for the database write would lose the outcome.
func TestTerminalWriteSurvivesACancelledContext(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
	self.runDKG(t, workersannouncementresponder.DKGResult{}, errors.New("the backend fell over"))
	begin := self.begin(t)

	failed := make(chan terminalRow, 1)
	self.ceremonies.EXPECT().Fail(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(ctx context.Context, _ ids.AttemptID, state account.AttemptState, failure account.AttemptFailure) {
			require.NoError(t, ctx.Err(),
				"the terminal write ran under the session's own cancelled context, not its own")
			failed <- terminalRow{state: state, failure: failure}
		}).
		Return(true, nil).Once()

	session, cancelSession := context.WithCancel(t.Context())
	cancelSession()

	frame, err := self.worker.Announce(session, sample.accountManifestControl(attempt), nil)
	require.NoError(t, err)

	requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
	waittest.Within(t, begin, recordWait, "the attempt was never begun")
	row := waittest.Within(t, failed, recordWait, "the failure was never recorded")
	require.Equal(t, account.AttemptStateNativeStateLost, row.state)
	require.Equal(t, account.AttemptFailureNativeStateLost, row.failure)
}
