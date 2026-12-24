package transferservice_test

import (
	"context"
	"errors"
	"testing"
	"time"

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
// through it, and after once the lock is held.
type steppedSettings struct {
	*postgres.SettingsRepo

	before func()
	after  func()
}

func (s steppedSettings) GetLockBySingleton(ctx context.Context) (*domainsettings.Settings, bool, error) {
	s.before()

	settings, found, err := s.SettingsRepo.GetLockBySingleton(ctx)

	s.after()

	return settings, found, err
}

// A transfer admission takes the vault row and then the settings row; a key
// generation in the same vault takes the settings row and then inserts its
// account, which references the vault row. Stepped so that each holds its
// first lock while the other asks for it, the two still both finish, time
// after time: the account insert does not wait on the vault row lock.
func TestATransferAndAKeyGenerationInOneVaultBothFinish(t *testing.T) {
	t.Parallel()

	made := newHolderWorld(t)
	owner := postgres.NewHandle(made.live.database.Pool(t))

	for round := range 5 {
		vaultHeld := make(chan struct{})
		settingsHeld := make(chan struct{})

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)

		transferring := make(chan error, 1)
		transfers := made.live.transfersWith(t, steppedSettings{
			SettingsRepo: postgres.NewSettingsRepo(made.live.worker),
			before:       func() { close(vaultHeld); <-settingsHeld },
			after:        func() {},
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
			before:       func() { <-vaultHeld },
			after:        func() { close(settingsHeld) },
		})

		manifest := transferManifest(made.account.Manifest, made.target.Manifest, 0)
		manifest.AccountID = uuid.Must(uuid.NewV7())

		_, err := generation.Admit(ctx, manifest)
		require.NoError(t, err, "round %d: the key generation did not finish", round)
		require.NoError(t, <-transferring, "round %d: the transfer did not finish", round)
		cancel()

		// The vault takes one unfinished key generation at a time.
		_, err = owner.Client(t.Context()).Exec(t.Context(),
			"UPDATE accounts SET state = 'failed', failure_code = 'test_failure' WHERE account_id = $1",
			manifest.AccountID)
		require.NoError(t, err)
	}
}

var errUnexpectedOutcome = errors.New("the transfer was not admitted")

// transfersWith is transfers judging the account limit through settings.
func (nd *node) transfersWith(t *testing.T, settings transferservice.Settings) *transferservice.Transfers {
	t.Helper()

	return nd.transfersOf(t, postgres.NewVaultRepo(nd.worker), settings)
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
