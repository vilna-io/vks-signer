package pgtest_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

const migrationsFromHere = "../../../database/postgres/migrations"

// latestMigration is the highest version among the committed migrations.
func latestMigration(t *testing.T) int64 {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(migrationsFromHere, "*.up.sql"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	var latest int64

	for _, file := range files {
		prefix, _, found := strings.Cut(filepath.Base(file), "_")
		require.True(t, found, file)

		version, err := strconv.ParseInt(prefix, 10, 64)
		require.NoError(t, err, file)

		latest = max(latest, version)
	}

	return latest
}

// databaseACL is the database's access list as PostgreSQL prints it.
func databaseACL(t *testing.T, conn *pgx.Conn, name string) string {
	t.Helper()

	var acl string
	require.NoError(t, conn.QueryRow(t.Context(),
		"SELECT datacl::text FROM pg_catalog.pg_database WHERE datname = $1", name).Scan(&acl))

	return acl
}

func TestACloneHoldsEveryCommittedMigrationFromOneRun(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)

	// golang-migrate keeps one row; a second run over the template would
	// have failed on its lock or left the row dirty.
	var (
		rows    int
		version int64
		dirty   bool
	)
	require.NoError(t, clone.Owner.QueryRow(t.Context(),
		"SELECT count(*), max(version), bool_or(dirty) FROM schema_migrations").Scan(&rows, &version, &dirty))
	require.Equal(t, 1, rows)
	require.Equal(t, latestMigration(t), version)
	require.False(t, dirty)
}

func TestAnEmptyCloneHasNoTableAndTheGrantsOfAClone(t *testing.T) {
	t.Parallel()

	empty := pgtest.Empty(t)
	clone := pgtest.Clone(t)

	var tables int
	require.NoError(t, empty.Owner.QueryRow(t.Context(),
		"SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname = 'public'").Scan(&tables))
	require.Zero(t, tables)

	acl := databaseACL(t, clone.Owner, clone.Name)
	require.Contains(t, acl, "signer_dev_api=c/", "the provisioning grants reach the clone")
	require.NotContains(t, acl, "=Tc/", "PUBLIC has no access, as provisioning leaves it")
	require.Equal(t, acl, databaseACL(t, clone.Owner, empty.Name))
	require.Equal(t, databaseACL(t, clone.Owner, "signer_template"), acl, "a clone has its template's grants")
}

func TestATemplateRefusesConnections(t *testing.T) {
	t.Parallel()

	clone := pgtest.Clone(t)

	for _, template := range []string{"signer_template", "signer_template_empty"} {
		conn, err := pgx.Connect(t.Context(), pgtest.DSNFor(t, clone.AdminDSN, template))
		if err == nil {
			require.NoError(t, conn.Close(t.Context()))
		}

		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr, template)
		require.Equal(t, "55000", pgErr.Code, "%s does not accept connections", template)
	}
}

func TestTwoClonesAreIndependent(t *testing.T) {
	t.Parallel()

	first := pgtest.Clone(t)
	second := pgtest.Clone(t)

	_, err := first.Owner.Exec(t.Context(), "INSERT INTO schema_migrations (version, dirty) VALUES (0, false)")
	require.NoError(t, err)

	var rows int
	require.NoError(t, second.Owner.QueryRow(t.Context(),
		"SELECT count(*) FROM schema_migrations WHERE version = 0").Scan(&rows))
	require.Zero(t, rows)
}

func TestMigrateRunsOnTheClone(t *testing.T) {
	t.Parallel()

	empty := pgtest.Empty(t)
	empty.Migrate(t, "up")

	var version int64
	require.NoError(t, empty.Owner.QueryRow(t.Context(),
		"SELECT version FROM schema_migrations").Scan(&version))
	require.Equal(t, latestMigration(t), version)
}

func TestASecondStartFails(t *testing.T) {
	t.Parallel()

	stop, err := database.Start(t.Context())
	require.Error(t, err)
	require.Nil(t, stop)
}

func TestCloneBeforeStartNamesTheMissingStart(t *testing.T) {
	t.Parallel()

	if os.Getenv(unstartedVariable) != "" { // testinfra:allow the switch of the child process, not an address
		pgtest.Clone(t)

		return
	}

	child := exec.CommandContext(t.Context(), os.Args[0],
		"-test.run=^TestCloneBeforeStartNamesTheMissingStart$", "-test.count=1")
	child.Env = append(os.Environ(), unstartedVariable+"=1")

	output, err := child.CombinedOutput()

	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "the child fails:\n%s", output)
	require.Contains(t, string(output), "testinfra.Start")
}
