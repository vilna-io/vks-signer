package transferservice_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// steppedSettings runs before ahead of every settings row lock taken
// through it, and after once the lock is held. before answers false when its
// context ended first, and the lock is then not asked for.
type steppedSettings struct {
	*postgres.SettingsRepo

	before func(ctx context.Context) bool
	after  func()
}

func (s steppedSettings) GetLockBySingleton(ctx context.Context) (*domainsettings.Settings, bool, error) {
	if !s.before(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the other admission")
	}

	settings, found, err := s.SettingsRepo.GetLockBySingleton(ctx)

	s.after()

	return settings, found, err
}

// awaiting waits for ready or for ctx to end, and reports whether ready came.
func awaiting(ctx context.Context, ready <-chan struct{}) bool {
	select {
	case <-ready:
		return true
	case <-ctx.Done():
		return false
	}
}

// A transfer admission takes the vault row and then the settings row; a key
// generation in the same vault takes the settings row and then inserts its
// account, which references the vault row. Stepped so that each holds its
// first lock while the other asks for it, the two still both finish, time
// after time: the account insert does not wait on the vault row lock.
func TestATransferAndAKeyGenerationInOneVaultBothFinish(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)

	for round := range 5 {
		steppedRound(t, made, round)
	}
}

// steppedRound is one round of the stepped admissions. A side that fails
// ends the round's context, so the other never waits on it with a unit open.
func steppedRound(t *testing.T, made world, round int) {
	t.Helper()

	vaultHeld := make(chan struct{})
	settingsHeld := make(chan struct{})

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	transferring := make(chan error, 1)
	transfers := made.live.transfersWith(t, steppedSettings{
		SettingsRepo: postgres.NewSettingsRepo(made.live.worker),
		before: func(ctx context.Context) bool {
			close(vaultHeld)

			return awaiting(ctx, settingsHeld)
		},
		after: func() {},
	})

	go func() {
		outcome, err := transfers.AdmitManifest(ctx, manifestDoor(made.manifest(1), 0))
		if err == nil && outcome != (transfer.Outcome{}) {
			err = errUnexpectedOutcome
		}

		transferring <- err
	}()

	generation := made.live.keyGeneration(steppedSettings{
		SettingsRepo: postgres.NewSettingsRepo(made.live.worker),
		before:       func(ctx context.Context) bool { return awaiting(ctx, vaultHeld) },
		after:        func() { close(settingsHeld) },
	})

	manifest := transferManifest(made.account.Manifest, made.target.Manifest, 0)
	manifest.AccountID = uuid.Must(uuid.NewV7())

	_, err := generation.Admit(ctx, manifest)
	if err != nil {
		// The transfer waits on this side; end it before failing the round.
		cancel()
		t.Logf("round %d: the transfer ended with %v", round, <-transferring)
	}

	require.NoError(t, err, "round %d: the key generation did not finish", round)
	require.NoError(t, <-transferring, "round %d: the transfer did not finish", round)

	// The vault takes one unfinished key generation at a time.
	_, err = made.live.database.Owner.Exec(t.Context(),
		"UPDATE accounts SET state = 'failed', failure_code = 'test_failure' WHERE account_id = $1",
		manifest.AccountID)
	require.NoError(t, err)
}

var errUnexpectedOutcome = errors.New("the transfer was not admitted")

// transfersWith is transfers judging the account limit through settings.
func (nd *node) transfersWith(t *testing.T, settings transferservice.Settings) *transferservice.Transfers {
	t.Helper()

	seams := nd.seams()
	seams.settings = settings

	return nd.transfersOf(t, seams)
}

// keyGeneration is the node's key generation admission, locking the settings
// row through settings.
func (nd *node) keyGeneration(settings accountservice.SettingsReader) *accountservice.Lifecycle {
	return accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:     postgres.NewManager(nd.worker),
		Accounts:    postgres.NewAccountRepo(nd.worker),
		Vaults:      postgres.NewVaultVersionRepo(nd.worker),
		Settings:    settings,
		Auditor:     auditservice.NewChain(postgres.NewAuditEventRepo(nd.worker), nd.self.Custodian),
		Materials:   nil,
		Epochs:      nil,
		Descriptors: nd.self.Backend,
		Now:         func() time.Time { return time.Now().UTC() },
	})
}

// steppedVaults runs at on the call-th vault row lock taken through it,
// after the lock is held when held is set and before it is asked for
// otherwise. at answers false when its context ended first, and the unit
// then ends.
type steppedVaults struct {
	transferservice.VaultLocker

	mu    sync.Mutex
	calls int
	call  int
	held  bool
	at    func(ctx context.Context) bool
	// waited is set by at when it saw another unit wait on a lock.
	waited bool
}

func (s *steppedVaults) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	s.mu.Lock()
	s.calls++
	step := s.calls == s.call
	s.mu.Unlock()

	if step && !s.held && !s.at(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the abort")
	}

	locked, found, err := s.VaultLocker.GetLockByVaultID(ctx, vaultID)

	if step && s.held && err == nil && !s.at(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the abort")
	}

	return locked, found, err
}

// The key attestation's unit takes the vault row and then the try row, as
// the abort of the same try does. Held after its vault lock until the abort
// is seen waiting on it, both finish and the abort deletes the attested try; held
// before its vault lock until the abort finished, the unit finds the try
// gone and answers try_gone. Neither order deadlocks.
func TestAKeyAttestationAndATryAbortBothFinish(t *testing.T) {
	t.Parallel()

	for name, step := range map[string]unitStep{
		"held after the vault lock": stepAfterVaultLock, "held before it": stepBeforeVaultLock,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			steppedAbort(t, step)
		})
	}
}

// unitStep is where the key attestation's unit is held while the abort of
// its try runs.
type unitStep int

const (
	stepAfterVaultLock unitStep = iota
	stepBeforeVaultLock
)

// steppedAbort is one order of the key attestation's unit and the abort of
// its try, the unit held at step.
func steppedAbort(t *testing.T, step unitStep) {
	t.Helper()

	held := step == stepAfterVaultLock

	made := newIssuing(t, transfertest.LayoutTwo)
	admission := manifestDoor(made.world.Manifest(1), 0)

	// Admitted first, so that the manifest's own storing unit is a repeat
	// and the key attestation's unit takes the second vault lock.
	_, err := transferservice.Admit(t.Context(), made.world.Transfers(t, made.a), requestDoor(admission))
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	manifest, err := artifacts.DecodeAccountManifest(admission.Manifest)
	require.NoError(t, err)

	aborts := made.world.Transfers(t, made.a)
	aborting := make(chan error, 1)
	abort := func() {
		aborting <- aborts.Abort(ctx, pairing.CeremonyAbort{
			AttemptID: admission.AttemptID, AccountID: made.world.Account.ID, AccountManifestHash: manifest.Hash(),
		})
	}

	stepped := &steppedVaults{VaultLocker: postgres.NewVaultRepo(made.a.Worker), call: 2, held: held}
	stepped.at = func(ctx context.Context) bool {
		go abort()

		if held {
			// Go on only once the abort waits on the vault row this unit
			// holds.
			stepped.waited = awaitLockWait(ctx, made.a)

			return stepped.waited
		}

		select {
		case err := <-aborting:
			aborting <- err

			return true
		case <-ctx.Done():
			return false
		}
	}

	params := made.world.TransfersParams(t, made.a)
	params.Vaults = stepped
	outcome, err := transfertest.Compose(t, params).AdmitManifest(ctx, admission)
	require.NoError(t, err)
	require.NoError(t, <-aborting)

	if held {
		require.NotNil(t, outcome.KeyAttestation, "the unit that held the vault row did not attest")
		require.True(t, stepped.waited, "the abort never waited on the vault row")
	} else {
		requireRefused(t, outcome, transfer.ReasonTryGone)
	}

	require.Zero(t, tryRows(t, made.a), "the abort left the try")
}

// awaitLockWait waits until a backend of party's database waits on a lock,
// and reports whether one did before ctx ended. pg_locks shows every
// backend's waits to every role, which pg_stat_activity's wait columns do
// not; its database name does.
func awaitLockWait(ctx context.Context, party *transfertest.Party) bool {
	for {
		var waiting bool

		err := party.Database.Owner.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_locks AS l JOIN pg_stat_activity AS a ON a.pid = l.pid
			WHERE NOT l.granted AND a.datname = current_database())`).Scan(&waiting)
		if err == nil && waiting {
			return true
		}

		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			return false
		}
	}
}
