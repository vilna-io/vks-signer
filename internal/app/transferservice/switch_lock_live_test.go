package transferservice_test

import (
	"context"
	"errors"
	"sync"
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
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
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

func (s *steppedSwitchAccounts) GetNoKeyLock(
	ctx context.Context, accountID ids.AccountID,
) (*account.Account, bool, error) {
	s.asked.Store(true)

	if s.before != nil && !s.before(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the other unit")
	}

	locked, found, err := s.AccountSwitcher.GetNoKeyLock(ctx, accountID)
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
// epoch 0 is refused once its unit finds the account moved: its base moved
// under it, or the target is no later than the account's new state.
func requireMovedAdmission(t *testing.T, outcome transfer.Outcome) {
	t.Helper()

	require.NotNil(t, outcome.Refusal, "the admission was not refused on the moved account")
	require.Contains(t, []transfer.Reason{transfer.ReasonVersionMoved, transfer.ReasonVersionNotLater},
		outcome.Refusal.Reason)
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

// awaitWaiters waits until count backends of party's database wait on a
// lock, or until ctx ends, and reports whether they did.
func awaitWaiters(ctx context.Context, pool *pgxpool.Pool, party *transfertest.Party, count int) bool {
	for lockWaiters(ctx, pool, party) < count {
		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			return false
		}
	}

	return true
}

// isDeadlock reports whether err is PostgreSQL's deadlock refusal.
func isDeadlock(err error) bool {
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) {
		return false
	}

	return postgresError.Code == "40P01"
}

// vaultUnits are the units of the account and its vault that run while the
// switch holds the account row: the transaction units that append their
// audit event under the account (an intent's ingress, a signing adoption, a
// participation and the end of a signing attempt), and the transfer units
// that take the vault row (the abort of the account's try) or skip the rows
// the switch holds (the try sweep).
type vaultUnits struct {
	ingress       func(ctx context.Context) error
	adoption      func(ctx context.Context) error
	participation func(ctx context.Context) error
	failSigning   func(ctx context.Context) error
	abort         func(ctx context.Context) error
	sweep         func(ctx context.Context) error
}

// unitsOf sets up, on party, a round of vaultUnits: an approved transaction
// to adopt a signing attempt of, and two signing transactions under running
// attempts, one to complete and one to fail.
func (s switching) unitsOf(t *testing.T, party *transfertest.Party) vaultUnits {
	t.Helper()

	service := transactions(party)
	approved := s.transactionIn(t, party, transactiondomain.StateApproved, "")
	completing := s.transactionIn(t, party, transactiondomain.StateSigning, account.AttemptStateRunning)
	failing := s.transactionIn(t, party, transactiondomain.StateSigning, account.AttemptStateRunning)
	candidate := s.intentOf(t)
	attemptID := newAttemptID()
	request := []byte("a signing request " + attemptID.String())
	try := s.restoration

	return vaultUnits{
		ingress: func(ctx context.Context) error {
			_, err := service.Announce(ctx, candidate)

			return err
		},
		adoption: func(ctx context.Context) error {
			_, err := service.AdoptSigning(ctx, s.adoption(approved.IntentID, attemptID, request))

			return err
		},
		participation: func(ctx context.Context) error {
			return service.CompleteParticipation(ctx, completing.IntentID, completing.SigningAttemptID)
		},
		failSigning: func(ctx context.Context) error {
			_, err := service.FailSigning(ctx, failing.SigningAttemptID, account.AttemptStateFailed, "SIGNING_FAILED")

			return err
		},
		abort: func(ctx context.Context) error {
			return s.world.Transfers(t, party).Abort(ctx, pairing.CeremonyAbort{
				AttemptID: try.AttemptID, AccountID: s.world.Account.ID, AccountManifestHash: try.Manifest.Hash(),
			})
		},
		sweep: func(ctx context.Context) error {
			return postgres.NewManager(party.Worker).Do(ctx, func(ctx context.Context) error {
				_, err := postgres.NewTransferRepo(party.Worker).ExpireSweep(ctx, time.Now().UTC(), 64)

				return err
			})
		},
	}
}

// all are the units by name.
func (u vaultUnits) all() map[string]func(ctx context.Context) error {
	return map[string]func(ctx context.Context) error{
		"ingress": u.ingress, "adoption": u.adoption, "participation": u.participation,
		"fail signing": u.failSigning, "abort": u.abort, "sweep": u.sweep,
	}
}

// transactionUnits are the units that take no vault row and wait for
// nothing the switch holds.
func transactionUnits() []string {
	return []string{"ingress", "adoption", "participation", "fail signing"}
}

// heldState is the account row's state at key epoch 0, as a round of the
// switch starts from.
type heldState struct {
	manifest    []byte
	hash        string
	certificate string
}

// startState reads party's account row as the round starts from it.
func (s switching) startState(t *testing.T, party *transfertest.Party) heldState {
	t.Helper()

	var state heldState
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(), `
		SELECT manifest_canonical, account_manifest_hash, active_certificate_hash FROM accounts
		WHERE account_id = $1 AND key_epoch = 0`, s.world.Account.ID.UUID()).
		Scan(&state.manifest, &state.hash, &state.certificate))

	return state
}

// moveBack puts party's account back on key epoch 0, as its owner: the
// account row, epoch and share at key epoch 0 as they were, and the rows of
// the final's key epoch but its acceptance and audit event gone, so the
// switch runs again.
func (s switching) moveBack(t *testing.T, party *transfertest.Party, state heldState) {
	t.Helper()

	tx, err := party.Database.Owner.Begin(t.Context())
	require.NoError(t, err)

	accountID := s.world.Account.ID.UUID()

	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE accounts SET key_epoch = 0, manifest_canonical = $2, account_manifest_hash = $3,
			active_certificate_hash = $4 WHERE account_id = $1`,
			[]any{accountID, state.manifest, state.hash, state.certificate}},
		{"DELETE FROM account_certificates WHERE account_id = $1 AND key_epoch = 1", []any{accountID}},
		{"DELETE FROM key_material WHERE account_id = $1 AND key_epoch = 1", []any{accountID}},
		{"DELETE FROM account_epochs WHERE account_id = $1 AND key_epoch = 1", []any{accountID}},
		{"UPDATE account_epochs SET state = 'active' WHERE account_id = $1 AND key_epoch = 0", []any{accountID}},
		{"UPDATE key_material SET state = 'active' WHERE account_id = $1 AND key_epoch = 0", []any{accountID}},
		{"DELETE FROM account_history WHERE account_id = $1 AND key_epoch = 1", []any{accountID}},
	} {
		_, err = tx.Exec(t.Context(), statement.sql, statement.args...)
		require.NoError(t, err, "%s", statement.sql)
	}

	require.NoError(t, tx.Commit(t.Context()))
}

// The switch, held after its account row lock, and the units of the
// account and its vault all finish, round after round, and none ends in a
// deadlock: the transaction units take the account row's key share for
// their audit event, which the switch's FOR NO KEY UPDATE leaves free, and
// finish while the switch holds the row; the abort waits for the vault row
// and runs after the switch.
func TestTheSwitchAndTheUnitsOfItsVaultAllFinish(t *testing.T) {
	t.Parallel()

	made := newSwitching(t)
	party := made.kept
	start := made.startState(t, party)

	for round := range 50 {
		if round > 0 {
			made.moveBack(t, party, start)
		}

		made.vaultRound(t, party, round)
	}
}

// vaultRound is one round of the switch and the units of its vault.
func (s switching) vaultRound(t *testing.T, party *transfertest.Party, round int) {
	t.Helper()

	units := s.unitsOf(t, party).all()
	pool := party.Database.Pool(t)

	defer pool.Close()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	var (
		mu      sync.Mutex
		results = make(map[string]error, len(units))
		running sync.WaitGroup
		txDone  sync.WaitGroup
	)

	txDone.Add(len(transactionUnits()))

	run := func(name string, unit func(ctx context.Context) error) {
		defer running.Done()

		err := unit(ctx)

		mu.Lock()
		results[name] = err
		mu.Unlock()

		for _, transactional := range transactionUnits() {
			if transactional == name {
				txDone.Done()
			}
		}
	}

	params := s.world.SwitchesParams(t, party)
	params.Accounts = &steppedSwitchAccounts{
		AccountSwitcher: params.Accounts,
		held: func(unit context.Context) bool {
			running.Add(len(units))

			for name, fn := range units {
				go run(name, fn)
			}

			// The transaction units finish while the switch holds the row;
			// the abort waits for the vault row the switch holds.
			finished := make(chan struct{})
			go func() { txDone.Wait(); close(finished) }()

			select {
			case <-finished:
			case <-time.After(2 * time.Second):
			case <-unit.Done():
				return false
			}

			// The abort waits for the vault row when the account still has
			// its try; give it the time to.
			waiting, stop := context.WithTimeout(unit, 2*time.Second)
			defer stop()

			awaitWaiters(waiting, pool, party, 1)

			return unit.Err() == nil
		},
	}

	switched, err := transfertest.ComposeSwitches(t, params).Take(ctx, s.world.Account.ID, frameOf(s.final))

	running.Wait()

	require.False(t, isDeadlock(err), "round %d: the switch ended in a deadlock: %v", round, err)
	require.NoError(t, err, "round %d: the switch did not finish", round)
	require.Equal(t, transfer.SwitchOutcomeSwitched, switched.Outcome, "round %d", round)

	for name, unitErr := range results {
		require.False(t, isDeadlock(unitErr), "round %d: %s ended in a deadlock: %v", round, name, unitErr)
		require.NoError(t, unitErr, "round %d: %s did not finish", round, name)
	}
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

	pool := party.Database.Pool(t)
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
