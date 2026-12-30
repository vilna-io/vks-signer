package transferservice_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// steppedSwitchAccounts runs held once the switch holds the account row,
// and before when the switch asks for it. Either answers false when its
// context ended first, and the unit then ends.
type steppedSwitchAccounts struct {
	transferservice.AccountSwitcher

	before func(ctx context.Context) bool
	held   func(ctx context.Context) bool
	asked  atomic.Bool
}

func (s *steppedSwitchAccounts) GetLockByAccountID(
	ctx context.Context, accountID ids.AccountID,
) (*account.Account, bool, error) {
	s.asked.Store(true)

	if s.before != nil && !s.before(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the other unit")
	}

	locked, found, err := s.AccountSwitcher.GetLockByAccountID(ctx, accountID)
	if err == nil && s.held != nil && !s.held(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the other units")
	}

	return locked, found, err
}

// steppedSwitchTries records whether the switch asked for the try row lock.
type steppedSwitchTries struct {
	transferservice.TryStore

	asked atomic.Bool
}

func (s *steppedSwitchTries) LockAccountTry(ctx context.Context, accountID ids.AccountID) (*transfer.Try, bool, error) {
	s.asked.Store(true)

	return s.TryStore.LockAccountTry(ctx, accountID)
}

// switchNow runs party's switch to the final certificate to its end in ctx.
func (s switching) switchNow(ctx context.Context, t *testing.T, party *transfertest.Party) error {
	t.Helper()

	switched, err := s.world.Switches(t, party).Take(ctx, s.world.Account.ID, frameOf(s.final))
	if err == nil && switched.Outcome != transfer.SwitchOutcomeSwitched {
		err = errUnexpectedOutcome
	}

	return err
}

// beforeVault is a vault locker that runs the switch on party to its end
// before the call-th vault row lock taken through it, which is the unit
// after the first look.
func (s switching) beforeVault(
	t *testing.T, party *transfertest.Party, call int, switchErr *error,
) *steppedVaults {
	t.Helper()

	stepped := &steppedVaults{VaultLocker: postgres.NewVaultRepo(party.Worker), call: call, held: false}
	stepped.at = func(context.Context) bool {
		// The unit's context carries its open unit; the switch runs units
		// of its own.
		*switchErr = s.switchNow(t.Context(), t, party)

		return *switchErr == nil
	}

	return stepped
}

// No unit stores a try, an acceptance, a restored share, a key attestation
// or a self-test on an account the switch moved: each unit, held after its
// first look on the state at key epoch 0 until the switch committed, judges
// again under the vault row and answers by its own rule. The other way
// round, a try an admission stored first is deleted by the switch.
func TestNoTransferUnitStoresOnAnAccountTheSwitchMoved(t *testing.T) {
	t.Parallel()

	t.Run("the admission", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.kept

		var switchErr error

		params := made.world.TransfersParams(t, party)
		params.Vaults = made.beforeVault(t, party, 1, &switchErr)

		outcome, err := transfertest.Compose(t, params).AdmitManifest(t.Context(),
			made.world.Admission(made.world.Manifest(2), newAttemptID()))
		require.NoError(t, err)
		require.NoError(t, switchErr)
		requireMovedAdmission(t, outcome)
		require.Zero(t, tryRows(t, party), "a try was stored on the moved account")
		made.requireOnTheFinal(t, party)
	})

	t.Run("the acceptance", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.kept
		made.resetRound(t, party, made.marks[party.ID])

		var switchErr error

		params := made.world.TransfersParams(t, party)
		params.Vaults = made.beforeVault(t, party, 1, &switchErr)

		outcome, err := transfertest.Compose(t, params).
			AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
		require.NoError(t, err)
		require.NoError(t, switchErr)
		// The draft's state is the account's now: the unit answers the
		// acceptance its certificate row holds and drops the one it signed.
		require.Nil(t, outcome.Refusal)
		require.Equal(t, made.ownIn(t, party), outcome.Acceptance)

		mark := made.storedAcceptanceOf(t, party)
		require.Equal(t, made.ownIn(t, party), mark.Bytes, "the acceptance's unit stored its own acceptance")
		require.Equal(t, 1, acceptedEvents(t, party), "the acceptance's unit recorded an acceptance")
		made.requireOnTheFinal(t, party)
	})

	t.Run("the key attestation", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.kept

		_, err := party.Database.Owner.Exec(t.Context(), `UPDATE transfer_tries
			SET key_attestation_canonical = NULL, key_attestation_signature = NULL, key_attested_at = NULL`)
		require.NoError(t, err)

		var switchErr error

		params := made.world.TransfersParams(t, party)
		params.Vaults = made.beforeVault(t, party, 2, &switchErr)

		outcome, err := transfertest.Compose(t, params).AdmitManifest(t.Context(),
			made.world.Admission(made.restoration.Manifest, made.restoration.AttemptID))
		require.NoError(t, err)
		require.NoError(t, switchErr)
		requireRefused(t, outcome, transfer.ReasonTryGone)
		require.Zero(t, tryRows(t, party))
		made.requireOnTheFinal(t, party)
	})

	t.Run("the self-test adoption", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.kept
		made.resetRound(t, party, made.marks[party.ID])
		made.recordBase(t, party)

		outcome, err := made.world.Transfers(t, party).
			AcceptDraft(t.Context(), made.world.Account.ID, draftFrame(made.draft))
		require.NoError(t, err)
		requireAccepted(t, outcome, made.draft, party)

		var switchErr error

		admitted, err := selfTestsOf(t, party, selfTestSeams{vaults: made.beforeVault(t, party, 1, &switchErr)}).
			Admit(t.Context(), made.selfTestRequest(t, party))
		require.NoError(t, err)
		require.NoError(t, switchErr)
		requireTestRefused(t, admitted, transfer.ReasonTryGone)
		require.Zero(t, count(t, party, "SELECT count(*) FROM transfer_self_tests"), "a self-test was stored")
		made.requireOnTheFinal(t, party)
	})

	t.Run("the restore", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.restoration.New
		bundle := made.world.Bundle(t, made.restoration)

		_, err := party.Database.Owner.Exec(t.Context(), `UPDATE transfer_tries
			SET attestation_canonical = NULL, attestation_signature = NULL, attested_at = NULL`)
		require.NoError(t, err)

		var switchErr error

		params := made.world.TransfersParams(t, party)
		params.Vaults = made.beforeVault(t, party, 1, &switchErr)

		outcome, err := transfertest.Compose(t, params).Restore(t.Context(), bundle)
		require.NoError(t, err)
		require.NoError(t, switchErr)
		require.Nil(t, outcome.Attestation, "the restore's unit answered an attestation on the moved account")
		requireRefused(t, outcome, transfer.ReasonTryGone)
		require.Zero(t, count(t, party, "SELECT count(*) FROM restored_shares"), "a restored share was stored")
		made.requireOnTheFinal(t, party)
	})

	t.Run("an admission stored first", func(t *testing.T) {
		t.Parallel()

		made := newSwitching(t)
		party := made.kept

		outcome, err := made.world.Transfers(t, party).AdmitManifest(t.Context(),
			made.world.Admission(made.world.Manifest(2), newAttemptID()))
		require.NoError(t, err)
		require.Nil(t, outcome.Refusal)

		stored, found, err := postgres.NewTransferRepo(party.Owner).AccountTry(t.Context(), made.world.Account.ID)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, uint64(2), stored.KeyEpoch)

		require.NoError(t, made.switchNow(t.Context(), t, party))
		require.Zero(t, tryRows(t, party), "the switch left a try of the previous state")
	})
}

// requireMovedAdmission checks that an admission judged on the state at key
// epoch 0 is refused once its unit finds the account moved: the unit judges
// the target against the account's new base, which is the target's own
// version, so it is not later.
func requireMovedAdmission(t *testing.T, outcome transfer.Outcome) {
	t.Helper()

	requireRefused(t, outcome, transfer.ReasonVersionNotLater)
}

// lockWaiters counts the backends of party's database that wait on a lock,
// read through pool: a query of the owner's single connection that its
// context ends closes that connection.
func lockWaiters(ctx context.Context, pool *pgxpool.Pool, party *transfertest.Party) int {
	var waiters int

	err := pool.QueryRow(ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks AS l
		JOIN pg_stat_activity AS a ON a.pid = l.pid
		WHERE NOT l.granted AND a.datname = $1`, party.Database.Name).Scan(&waiters)
	if err != nil {
		return 0
	}

	return waiters
}

// isDeadlock reports whether err is PostgreSQL's deadlock refusal.
func isDeadlock(err error) bool {
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) {
		return false
	}

	return postgresError.Code == "40P01"
}

// The switch takes the vault row before the account row: while another
// transaction holds the vault row, the switch waits without the account
// row, and a unit of the account service that locks the account row
// meanwhile commits. Once the vault row is free the switch finishes.
func TestTheSwitchTakesTheVaultBeforeTheAccount(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept

	holder, err := party.Database.Owner.Begin(t.Context())
	require.NoError(t, err)

	defer func() { _ = holder.Rollback(context.WithoutCancel(t.Context())) }()

	_, err = holder.Exec(t.Context(), "SELECT 1 FROM vaults WHERE vault_id = $1 FOR NO KEY UPDATE",
		made.world.VaultID().UUID())
	require.NoError(t, err)

	params := made.world.SwitchesParams(t, party)
	accounts := &steppedSwitchAccounts{AccountSwitcher: params.Accounts}
	params.Accounts = accounts

	switching := make(chan error, 1)

	go func() {
		switched, takeErr := transfertest.ComposeSwitches(t, params).
			Take(t.Context(), made.world.Account.ID, frameOf(made.final))
		if takeErr == nil && switched.Outcome != transfer.SwitchOutcomeSwitched {
			takeErr = errUnexpectedOutcome
		}

		switching <- takeErr
	}()

	pgtest.AwaitRowLockWaiters(t, party.Database, 1, 30*time.Second, "the switch never waited on the vault row")
	require.False(t, accounts.asked.Load(), "the switch asked for the account row before the vault row")

	require.NoError(t, postgres.NewManager(party.Worker).Do(t.Context(), func(ctx context.Context) error {
		_, found, lockErr := postgres.NewAccountRepo(party.Worker).GetLockByAccountID(ctx, made.world.Account.ID)
		if lockErr == nil && !found {
			lockErr = errUnexpectedOutcome
		}

		return lockErr
	}), "a unit of the account service did not lock the account row while the switch waited")

	require.NoError(t, holder.Rollback(t.Context()))
	require.NoError(t, <-switching)
	made.requireOnTheFinal(t, party)
}

// The switch takes the account row before the try row: while another
// transaction holds the account row FOR UPDATE, the switch waits without the
// try row, and an admission of the account meanwhile waits on the vault row
// the switch holds, not on the try. Once the account row is free both
// finish, and the admission finds the account moved.
func TestTheSwitchTakesTheAccountBeforeTheTry(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept

	holder, err := party.Database.Owner.Begin(t.Context())
	require.NoError(t, err)

	defer func() { _ = holder.Rollback(context.WithoutCancel(t.Context())) }()

	_, err = holder.Exec(t.Context(), "SELECT 1 FROM accounts WHERE account_id = $1 FOR UPDATE",
		made.world.Account.ID.UUID())
	require.NoError(t, err)

	params := made.world.SwitchesParams(t, party)
	tries := &steppedSwitchTries{TryStore: params.Tries}
	params.Tries = tries

	switching := make(chan error, 1)

	go func() {
		switched, takeErr := transfertest.ComposeSwitches(t, params).
			Take(t.Context(), made.world.Account.ID, frameOf(made.final))
		if takeErr == nil && switched.Outcome != transfer.SwitchOutcomeSwitched {
			takeErr = errUnexpectedOutcome
		}

		switching <- takeErr
	}()

	pgtest.AwaitRowLockWaiters(t, party.Database, 1, 30*time.Second, "the switch never waited on the account row")
	require.False(t, tries.asked.Load(), "the switch asked for the try row before the account row")

	admissionTries := &steppedSwitchTries{TryStore: postgres.NewTransferRepo(party.Worker)}
	admitting := make(chan transfer.Outcome, 1)
	transfers := made.world.TransfersParams(t, party)
	transfers.Tries = admissionTries

	go func() {
		outcome, admitErr := transfertest.Compose(t, transfers).AdmitManifest(t.Context(),
			made.world.Admission(made.world.Manifest(2), newAttemptID()))
		if admitErr != nil {
			outcome = transfer.Outcome{Silent: "the admission failed"}
		}

		admitting <- outcome
	}()

	pool := party.Database.Pool(t, pgtest.Owner, 3)
	defer pool.Close()

	deadline := time.Now().Add(30 * time.Second)

	for lockWaiters(t.Context(), pool, party) < 2 {
		select {
		case outcome := <-admitting:
			require.FailNow(t, "the admission finished while the switch held the vault row",
				"refusal %+v, silent %q", outcome.Refusal, outcome.Silent)
		case <-time.After(10 * time.Millisecond):
		}

		require.True(t, time.Now().Before(deadline), "the admission never waited")
	}

	require.False(t, admissionTries.asked.Load(), "the admission waited on the try row, not the vault row")

	require.NoError(t, holder.Rollback(t.Context()))
	require.NoError(t, <-switching)
	requireMovedAdmission(t, <-admitting)
	made.requireOnTheFinal(t, party)
}
