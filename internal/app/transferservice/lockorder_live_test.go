package transferservice_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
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
		if err == nil && !reflect.DeepEqual(outcome, transfer.Outcome{}) {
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
