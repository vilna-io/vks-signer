package postgres_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// previousBuildStatements reads the statements the previous release runs on
// vaults, keyed by their sqlc names.
func previousBuildStatements(t *testing.T) map[string]string {
	t.Helper()

	raw, err := os.ReadFile("testdata/previous_build_vault_statements.sql")
	require.NoError(t, err)

	statements := map[string]string{}

	for _, part := range strings.Split(string(raw), "-- name: ")[1:] {
		header, body, found := strings.Cut(part, "\n")
		require.True(t, found)

		name, _, _ := strings.Cut(header, " ")
		statements[name] = strings.TrimSpace(body)
	}

	require.Len(t, statements, 3)

	return statements
}

// A build of the previous release keeps running against this schema until
// both processes are replaced: its worker announces and sweeps invitations,
// its API records the managers' decisions, all on vaults. Its statements name
// their columns, so the new columns take their defaults, and every row it
// writes is a first version the new constraints and guards accept.
func TestThePreviousBuildsWritesStayReadable(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t)
	statements := previousBuildStatements(t)

	insert := func(t *testing.T, receivedAt time.Time) uuid.UUID {
		t.Helper()

		vaultID := uuid.Must(uuid.NewV7())
		rows, err := schema.signer.Query(t.Context(), statements["VaultInsert"],
			vaultID, randomHash(t), "invited", []byte("first version manifest"),
			receivedAt, receivedAt.Add(time.Hour), receivedAt, receivedAt)
		require.NoError(t, err)

		returned := 0
		for rows.Next() {
			values, valuesErr := rows.Values()
			require.NoError(t, valuesErr)
			require.Len(t, values, 13, "the previous release reads back the columns it knows")

			returned++
		}

		require.NoError(t, rows.Err())
		require.Equal(t, 1, returned)

		return vaultID
	}

	decided := insert(t, schema.now)
	swept := insert(t, schema.now.Add(-2*time.Hour))
	pending := insert(t, schema.now)

	tag, err := schema.api.Exec(t.Context(), statements["VaultUpdateDecision"],
		"accepted", "accepted", "manager", []byte("manager decision artifact"), randomHash(t),
		schema.now, schema.now, decided)
	require.NoError(t, err, "the previous API records a decision")
	require.Equal(t, int64(1), tag.RowsAffected())

	tag, err = schema.signer.Exec(t.Context(), statements["VaultExpireSweep"], schema.now, int64(10))
	require.NoError(t, err, "the previous worker sweeps")
	require.Equal(t, int64(1), tag.RowsAffected())

	// Rows the previous release never wrote stay out of its reach: its sweep
	// selects invitations only, and a decision on a joining or joined vault
	// is refused by the guard.
	joining := schema.vault(t, "joining")
	joined := schema.vault(t, "joined")

	// Past every window: of the three rows still open, only the pending
	// invitation is the previous sweep's.
	tag, err = schema.signer.Exec(t.Context(), statements["VaultExpireSweep"], schema.now.Add(48*time.Hour), int64(10))
	require.NoError(t, err)
	require.Equal(t, int64(1), tag.RowsAffected(), "only the pending invitation is swept")

	for vaultID, refusal := range map[uuid.UUID]string{joining: refusedLeavingJoining, joined: refusedLeavingJoined} {
		_, err = schema.api.Exec(t.Context(), statements["VaultUpdateDecision"],
			"accepted", "accepted", "manager", []byte("manager decision artifact"), randomHash(t),
			schema.now, schema.now, vaultID)
		requireRefusedBy(t, err, refusal)
	}

	for vaultID, state := range map[uuid.UUID]string{
		decided: "accepted", swept: "expired", pending: "expired", joining: "joining", joined: "joined",
	} {
		var (
			stored, membership string
			finalSequence      int64
			restored           bool
		)
		require.NoError(t, schema.owner.QueryRow(t.Context(), `
			SELECT state, final_sequence, membership, restored_from_backup FROM vaults WHERE vault_id = $1`,
			vaultID).Scan(&stored, &finalSequence, &membership, &restored))
		require.Equal(t, state, stored)
		require.Equal(t, map[bool]int64{true: 1}[state == "joined"], finalSequence,
			"a row of the previous release keeps its first version as the current final one")
		require.Equal(t, "member", membership)
		require.False(t, restored)
	}
}

// The rows the previous release writes read back through this release's
// repositories as the first version of their vault, in the state that
// release left them: an accepted invitation is the current final version, an
// expired one stays off the chain, an open one is pending.
func TestThePreviousBuildsRowsReadBackAsTheirFirstVersion(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t)
	statements := previousBuildStatements(t)
	signer := connectAsRole(t, store.testDB.adminDSN, store.testDB.name, signerRole)
	api := connectAsRole(t, store.testDB.adminDSN, store.testDB.name, apiRole)

	insert := func(t *testing.T, receivedAt time.Time) *vault.Vault {
		t.Helper()

		value := repositoryTestVault(uuid.Must(uuid.NewV7()))
		rows, err := signer.Query(t.Context(), statements["VaultInsert"],
			value.VaultID.UUID(), value.VaultHash, "invited", value.Manifest.Canonical(),
			receivedAt, receivedAt.Add(time.Hour), receivedAt, receivedAt)
		require.NoError(t, err)
		rows.Close()
		require.NoError(t, rows.Err())

		return value
	}

	decided := insert(t, store.now)
	swept := insert(t, store.now.Add(-2*time.Hour))
	pending := insert(t, store.now)

	tag, err := api.Exec(t.Context(), statements["VaultUpdateDecision"],
		"accepted", "accepted", "manager", []byte("manager decision artifact"), hashOf("decision"),
		store.now, store.now, decided.VaultID.UUID())
	require.NoError(t, err)
	require.Equal(t, int64(1), tag.RowsAffected())

	tag, err = signer.Exec(t.Context(), statements["VaultExpireSweep"], store.now, int64(10))
	require.NoError(t, err)
	require.Equal(t, int64(1), tag.RowsAffected())

	for _, tc := range []struct {
		row    *vault.Vault
		state  vault.State
		status vault.VersionStatus
		final  bool
	}{
		{decided, vault.StateAccepted, vault.VersionStatusFinal, true},
		{swept, vault.StateExpired, vault.VersionStatusExpiredOnly, false},
		{pending, vault.StateInvited, vault.VersionStatusPending, false},
	} {
		row, found, getErr := store.apiVaults.GetByVaultID(t.Context(), tc.row.VaultID)
		require.NoError(t, getErr)
		require.True(t, found)
		require.Equal(t, tc.state, row.State)
		require.Equal(t, uint64(0), row.FinalSequence)
		require.Equal(t, vault.MembershipMember, row.Membership)
		require.False(t, row.RestoredFromBackup)

		version, found, getErr := store.apiVersions.VersionByHash(t.Context(), tc.row.VaultHash)
		require.NoError(t, getErr)
		require.True(t, found)
		require.Equal(t, uint64(0), version.Sequence)
		require.Equal(t, tc.status, version.Status)
		require.Equal(t, tc.row.Manifest.Hash(), version.Manifest.Hash())

		_, onChain, getErr := store.apiVersions.CurrentFinal(t.Context(), tc.row.VaultID)
		require.NoError(t, getErr)
		require.Equal(t, tc.final, onChain)
	}
}
