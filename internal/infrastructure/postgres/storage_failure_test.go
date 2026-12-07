package postgres_test

import (
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// A storage failure is classified as storage.failure for the transport and
// carries the place that raised it for the report: the call-site frames of the
// repository survive the join of the classification with the driver's cause.
func TestStorageFailureCarriesItsCallSite(t *testing.T) {
	t.Parallel()

	// Port 1 refuses every connection at once, so the query fails without a
	// database behind it.
	pool, err := pgxpool.New(t.Context(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	repo := postgres.NewSettingsRepo(postgres.NewDatabase(pool))

	_, _, err = repo.Get(t.Context())

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.NotEmpty(t, werr.Callers(err), "the failure carries no call-site frames")

	var raised []string
	for frame := range werr.Frames(err) {
		raised = append(raised, frame.FuncName)
	}

	require.Contains(t, raised[len(raised)-1], "SettingsRepo).Get",
		"the innermost frame is the repository method that raised the failure")
}
