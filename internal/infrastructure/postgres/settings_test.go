package postgres_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The settings singleton is the one row both processes write, each through
// its own half. These tests pin the three properties that half-ownership
// stands on: absence reads as (nil, nil), the name upsert never mints a
// second row, and a Hub answer never moves the manager's name.

func TestSettingsRepo_GetWithoutARowReportsAbsence(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))

	_, present, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.False(t, present)
}

func TestSettingsRepo_SetNameUpsertsTheSingleton(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))
	now := repositoryTestTime()

	require.NoError(t, repo.SetName(t.Context(), "signer-01", now))
	require.NoError(t, repo.SetName(t.Context(), "renamed-02", now.Add(time.Second)))

	found, present, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.True(t, present)
	require.Equal(t, domainsettings.Name("renamed-02"), found.Name)
	require.Equal(t, now.Add(time.Second), found.UpdatedAt, "a rename must advance the row's timestamp")

	var rows int
	require.NoError(t, testDB.owner.
		QueryRow(t.Context(), "SELECT count(*) FROM settings").Scan(&rows))
	require.Equal(t, 1, rows, "the second SetName must rename in place, not add a row")
}

func TestSettingsRepo_SetHubNameDoesNotTouchTheManagerHalf(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))
	now := repositoryTestTime()

	require.NoError(t, repo.SetName(t.Context(), "signer-01", now))

	err := repo.SetHubName(t.Context(), "signer-01", domainsettings.HubNameStatusAccepted, now.Add(time.Second))
	require.NoError(t, err)

	found, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, domainsettings.Name("signer-01"), found.Name, "the Hub's answer must not rename")
	require.Equal(t, "signer-01", found.HubName)
	require.Equal(t, domainsettings.HubNameStatusAccepted, found.HubNameStatus)
	require.Equal(t, now.Add(time.Second), found.UpdatedAt)
}

// The hub half before any Hub answered: the row the first name PUT created
// carries the schema's own neutral defaults, which is what the api process's
// INSERT privileges could not have written.
func TestSettingsRepo_FreshRowCarriesTheNeutralHubHalf(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))

	require.NoError(t, repo.SetName(t.Context(), "signer-01", repositoryTestTime()))

	found, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Empty(t, found.HubName)
	require.Equal(t, domainsettings.HubNameStatusUnknown, found.HubNameStatus)
}

// The account limit of a fresh row is the one the API's insert names: the
// column has no default of its own, so no row can carry a limit nobody wrote,
// and a later rename leaves the limit the managers set. The writes run as the
// API role, the one that performs them.
func TestAFreshSettingsRowNamesItsAccountLimit(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.clone.Conn(t, pgtest.API)))

	require.NoError(t, repo.SetName(t.Context(), "signer-01", repositoryTestTime()))

	found, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, domainsettings.DefaultMaxAccounts, found.MaxAccounts)

	var hasDefault bool
	require.NoError(t, testDB.owner.QueryRow(t.Context(), `
		SELECT column_default IS NOT NULL
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'settings' AND column_name = 'max_accounts'`,
	).Scan(&hasDefault))
	require.False(t, hasDefault, "max_accounts has a column default")

	require.NoError(t, repo.SetMaxAccounts(t.Context(), 5, repositoryTestTime()))
	require.NoError(t, repo.SetName(t.Context(), "renamed-02", repositoryTestTime()))
	found, _, err = repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, 5, found.MaxAccounts, "a rename reset the account limit")
}

// No row means the manager never named this signer, which no paired session
// can be. The update matches nothing, succeeds, and mints nothing — the
// signer process's role holds no INSERT privilege on this table.
func TestSettingsRepo_SetHubNameWithoutARowIsANoop(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))

	err := repo.SetHubName(t.Context(), "anything", domainsettings.HubNameStatusAccepted, repositoryTestTime())
	require.NoError(t, err)

	_, present, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.False(t, present)
}

// A status outside the closed vocabulary is refused here rather than by the
// row's CHECK: the caller maps a wire enum onto the domain type, and a value
// that mapping produced but no constant holds is a caller bug this seam
// names, not a constraint violation to unwrap.
func TestSettingsRepo_SetHubNameRefusesAnUnknownStatus(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))
	require.NoError(t, repo.SetName(t.Context(), "signer-01", repositoryTestTime()))

	err := repo.SetHubName(t.Context(), "signer-01", domainsettings.HubNameStatus("GARBAGE"), repositoryTestTime())
	require.ErrorContains(t, err, "unknown Hub name status")
}

// The admission ceiling moves on both edges of its accepted range, in place,
// and each move advances the row's timestamp like every other write to it.
func TestSettingsRepo_SetMaxAccountsMovesTheCeiling(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))
	now := repositoryTestTime()

	require.NoError(t, repo.SetName(t.Context(), "signer-01", now))

	require.NoError(t, repo.SetMaxAccounts(t.Context(), domainsettings.MinMaxAccounts, now.Add(time.Second)))
	found, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, domainsettings.MinMaxAccounts, found.MaxAccounts)
	require.Equal(t, now.Add(time.Second), found.UpdatedAt)

	require.NoError(t, repo.SetMaxAccounts(t.Context(), domainsettings.MaxMaxAccounts, now.Add(2*time.Second)))
	found, _, err = repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, domainsettings.MaxMaxAccounts, found.MaxAccounts)

	var rows int
	require.NoError(t, testDB.owner.
		QueryRow(t.Context(), "SELECT count(*) FROM settings").Scan(&rows))
	require.Equal(t, 1, rows, "the ceiling moves in place, it does not add rows")
}

// The row's own CHECK backs the seam the service checks in front of: a value
// outside [1, 1000000] that reached the statement anyway is refused by the
// constraint, not written clamped.
func TestSettingsRepo_SetMaxAccountsCheckBacksTheSeam(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))
	require.NoError(t, repo.SetName(t.Context(), "signer-01", repositoryTestTime()))

	err := repo.SetMaxAccounts(t.Context(), 0, repositoryTestTime())
	require.ErrorContains(t, err, "settings_max_accounts_check")
	require.ErrorIs(t, err, errorz.StorageFailure)

	found, _, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.Equal(t, domainsettings.DefaultMaxAccounts, found.MaxAccounts, "the refused write must not land")
}

// No row means the manager never named this signer, and a ceiling addressed
// at nobody is refused rather than no-opped: this method's caller is the
// manager's own PUT, and a limit written nowhere must not read as success.
func TestSettingsRepo_SetMaxAccountsRefusesAnUnnamedSigner(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	repo := postgres.NewSettingsRepo(postgres.NewHandle(testDB.owner))

	err := repo.SetMaxAccounts(t.Context(), 5, repositoryTestTime())
	require.ErrorIs(t, err, errorz.SignerNotFound)

	_, present, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.False(t, present)
}
