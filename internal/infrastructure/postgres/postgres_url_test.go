package postgres_test

import (
	"context"
	"os/exec"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestPostgresURLOverridesQueryIdentity(t *testing.T) {
	t.Parallel()
	database := newTestDatabase(t)
	input := database.adminDSN + "&dbname=postgres&user=app&password=app"
	command := exec.CommandContext(
		t.Context(),
		"node",
		"../../../build/postgres-url.mjs",
		input,
		database.name,
		"signer_dev_ddl",
	)
	output, err := command.Output()
	require.NoError(t, err)
	conn, err := pgx.Connect(t.Context(), string(output))
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close(context.WithoutCancel(t.Context()))) }()
	var name, role string
	require.NoError(t, conn.QueryRow(t.Context(), "SELECT current_database(),current_user").Scan(&name, &role))
	require.Equal(t, database.name, name)
	require.Equal(t, "signer_dev_ddl", role)
}
