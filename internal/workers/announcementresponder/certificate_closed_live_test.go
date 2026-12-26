package announcementresponder_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// A delayed draft crosses the real worker, account service and Postgres
// boundary. The account is genuinely failed before the draft arrives, so a
// fake service cannot manufacture the refusal this test expects.
func TestDelayedDraftCertificateForClosedAccountIsRefusedWithoutAcceptance(t *testing.T) {
	t.Parallel()

	sample := newFixture(t)
	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	handle := postgres.NewHandle(database.Pool(t))
	manager := postgres.NewManager(handle)
	accounts := postgres.NewAccountRepo(handle)
	vaults := postgres.NewVaultRepo(handle)
	attempts := postgres.NewCeremonyAttemptRepo(handle)
	certificates := postgres.NewCertificateRepo(handle)
	auditor := &seamAudit{}
	identity := newSeamIdentity(t, sample)

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		storedVault := sample.vaultRow(vault.StateInvited)
		_, err := vaults.Insert(ctx, storedVault)
		if err != nil {
			return err
		}

		storedVault.State = vault.StateAccepted
		storedVault.Acceptance = storedVaultAcceptance(
			[]byte("the manager decision"), []byte("the manager signature"))
		_, err = vaults.UpdateDecision(ctx, storedVault)
		if err != nil {
			return err
		}

		_, _, err = accounts.Create(ctx, sample.accountRow(account.StateProvisioning), sample.epochRow())
		if err != nil {
			return err
		}

		pending := sample.attemptRow(
			ids.AttemptID(sample.dkgAttemptID()), account.AttemptKindDKG, account.AttemptStatePending)
		_, err = attempts.Insert(ctx, pending)
		if err != nil {
			return err
		}

		succeeded := sample.dkgAttemptRow(t)
		started, ended := testNow(), testNow()
		succeeded.StartedAt = null.From(started)
		succeeded.EndedAt = null.From(ended)
		_, err = attempts.UpdateOutcome(ctx, succeeded)

		return err
	}))

	accountService := accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:   manager,
		Accounts:  accounts,
		Materials: postgres.NewMaterialRepo(handle),
		Epochs:    postgres.NewEpochRepo(handle),
		Auditor:   auditor,
		Now:       testNow,
	})
	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesParams{
		Manager:      manager,
		Outermost:    manager,
		Vaults:       postgres.NewVaultRepo(handle),
		Acceptances:  postgres.NewAcceptanceRepo(handle),
		Accounts:     accounts,
		Epochs:       postgres.NewEpochRepo(handle),
		Attempts:     attempts,
		Materials:    postgres.NewMaterialRepo(handle),
		Certificates: certificates,
		Auditor:      auditor,
		Identity:     identity,
		Now:          testNow,
	})
	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		AcceptedVaults: postgres.NewVaultVersionRepo(handle),
		Accounts:       ceremonies,
		Ceremonies:     signer.ProvideCeremonies(ceremonies),
		Closer:         signer.ProvideCloser(accountService),
		Chains:         testChains,
		Now:            testNow,
	})

	_, err := accountService.Close(
		t.Context(), ids.AccountID(sample.accountID), sample.accountM.Hash(), "aborted")
	require.NoError(t, err)

	frame, err := worker.Announce(
		t.Context(), sample.certificateControl(sample.certificate(t), nil), nil)
	require.NoError(t, err)
	requireRefusal(t, frame, pairing.ErrorAccountStateInvalid)
	require.Zero(t, identity.signCalls, "the closed account's draft was signed")

	_, found, err := certificates.GetByAccountIDAndKeyEpoch(
		t.Context(), ids.AccountID(sample.accountID), 0)
	require.NoError(t, err)
	require.False(t, found)
}
