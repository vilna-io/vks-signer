package postgres_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func TestTheSignerRoleCannotInsertAForgedManagerDecision(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	signer := connectAsRole(t, testDB.adminDSN, testDB.name, signerRole)

	now := time.Date(2026, time.September, 6, 13, 0, 0, 0, time.UTC)
	vaultID := uuid.Must(uuid.NewV7())
	artifactBytes := []byte("a decision artifact the manager never signed")

	_, err := signer.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical,
			decision, decision_source, decision_artifact_bytes, decision_artifact_hash, decided_at,
			received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, 'accepted', $3, 'accepted', 'manager', $4, $5, $6, $6, $7, $6, $6)`,
		vaultID, hashValue('1'), []byte("manifest canonical"),
		artifactBytes, hashValue('2'), now, now.Add(time.Hour))
	require.Equal(t, "42501", postgresCode(t, err),
		"the signer role forged a vault the manager had accepted")

	// The announcement's own columns still work: this is a narrowing, not a
	// revocation, and a signer that could no longer announce a vault would
	// have no workflow at all.
	_, err = signer.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical,
			received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		vaultID, hashValue('1'), []byte("manifest canonical"), now, now.Add(time.Hour))
	require.NoError(t, err, "the signer role can no longer announce a vault at all")

	// The account and its first epoch are a creation-order circle under the
	// DEFERRABLE accounts_active_epoch_fkey, so they are born together.
	accountID := uuid.Must(uuid.NewV7())
	tx, err := signer.Begin(t.Context())
	require.NoError(t, err)

	_, err = tx.Exec(t.Context(), `
		INSERT INTO accounts (
			account_id, vault_id, address_format, chain_family, suite, key_epoch,
			state, manifest_canonical, account_manifest_hash, created_at, updated_at
		) VALUES ($1, $2, 'evm', 'evm', 'cb-mpc/ecdsa-mp-ac/v1', 0, 'provisioning', $3, $4, $5, $5)`,
		accountID, vaultID, []byte("manifest canonical"), bareDigest('a'), now)
	require.NoError(t, err)

	_, err = tx.Exec(t.Context(), `
		INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, 0, 'preparing', $2, $2)`, accountID, now)
	require.NoError(t, err)
	require.NoError(t, tx.Commit(t.Context()))

	intentID := uuid.Must(uuid.NewV7())
	_, err = signer.Exec(t.Context(), `
		INSERT INTO transactions (
			intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes, intent_hash,
			view,
			decision, decision_source, decision_artifact_bytes, decision_artifact_hash, decided_at,
			received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, 0, 'transfer', 'eip155:11155111', 'approved', $3, $4,
			'{}'::jsonb, 'approved', 'manager', $5, $6, $7, $7, $8, $7, $7)`,
		intentID, accountID, []byte("exact intent"), hashValue('3'),
		artifactBytes, hashValue('4'), now, now.Add(time.Hour))
	require.Equal(t, "42501", postgresCode(t, err),
		"the signer role forged a transaction the manager had approved")

	_, err = signer.Exec(t.Context(), `
		INSERT INTO transactions (
			intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes, intent_hash,
			view, received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, 0, 'transfer', 'eip155:11155111', 'pending_decision', $3, $4,
			'{}'::jsonb, $5, $6, $5, $5)`,
		intentID, accountID, []byte("exact intent"), hashValue('3'), now, now.Add(time.Hour))
	require.NoError(t, err, "the signer role can no longer announce a transaction at all")
}

// The expiry sweep is the signer process's job, and what it needs on a vault is
// the state and the touch time and nothing else: it can retire an invitation,
// and it still cannot dress one up as a decision the manager never made.
func TestTheSignerRoleCanExpireButNotDecideAVault(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	signer := connectAsRole(t, testDB.adminDSN, testDB.name, signerRole)

	now := time.Date(2026, time.September, 6, 13, 0, 0, 0, time.UTC)
	vaultID := uuid.Must(uuid.NewV7())

	_, err := signer.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical,
			received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		vaultID, hashValue('1'), []byte("manifest canonical"), now, now.Add(time.Hour))
	require.NoError(t, err)

	_, err = signer.Exec(t.Context(), `UPDATE vaults SET decision = 'accepted' WHERE vault_id = $1`, vaultID)
	require.Equal(t, "42501", postgresCode(t, err), "the signer role wrote a vault decision")

	tag, err := signer.Exec(t.Context(),
		`UPDATE vaults SET state = 'expired', updated_at = $2 WHERE vault_id = $1`, vaultID, now.Add(2*time.Hour))
	require.NoError(t, err, "the signer role cannot retire an invitation whose window closed")
	require.Equal(t, int64(1), tag.RowsAffected())
}

// hub_support is the worker's record and the API's read: the signer role
// inserts and updates it, the API role only reads it, and neither deletes or
// truncates it (the row goes with the pairing, by the foreign key).
func TestHubSupportIsWrittenByTheSignerAndReadByTheAPI(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)

	for _, grant := range []struct {
		role, privilege string
		held            bool
	}{
		{signerRole, "SELECT", true},
		{signerRole, "INSERT", true},
		{signerRole, "UPDATE", false}, // column-scoped below, never the key
		{signerRole, "DELETE", false},
		{signerRole, "TRUNCATE", false},
		{signerRole, "REFERENCES", false},
		{signerRole, "TRIGGER", false},
		{apiRole, "SELECT", true},
		{apiRole, "INSERT", false},
		{apiRole, "UPDATE", false},
		{apiRole, "DELETE", false},
		{apiRole, "TRUNCATE", false},
		{apiRole, "REFERENCES", false},
		{apiRole, "TRIGGER", false},
	} {
		require.Equal(t, grant.held, hasTablePrivilege(t, testDB.owner, grant.role, "hub_support", grant.privilege),
			"%s %s on hub_support", grant.role, grant.privilege)
	}

	// Column privileges, read from the catalog for every column, so a stray
	// column-level grant shows up as well as a table-level one.
	rows, err := testDB.owner.Query(t.Context(), `
		SELECT column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'hub_support'`)
	require.NoError(t, err)
	columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.Len(t, columns, 15)

	for _, column := range columns {
		for _, privilege := range []string{"INSERT", "UPDATE", "REFERENCES"} {
			require.False(t, hasColumnPrivilege(t, testDB.owner, apiRole, "hub_support", column, privilege),
				"API %s on hub_support.%s", privilege, column)
		}
		require.Equal(t, column != "hub_id", hasColumnUpdate(t, testDB.owner, signerRole, "hub_support", column),
			"signer UPDATE on hub_support.%s", column)
		require.False(t, hasColumnPrivilege(t, testDB.owner, signerRole, "hub_support", column, "REFERENCES"),
			"signer REFERENCES on hub_support.%s", column)
	}

	paired := seedHubPairing(t, postgres.NewHandle(testDB.owner))
	signer := postgres.NewHubSupportRepo(postgres.NewHandle(connectAsRole(t, testDB.adminDSN, testDB.name, signerRole)))
	api := postgres.NewHubSupportRepo(postgres.NewHandle(connectAsRole(t, testDB.adminDSN, testDB.name, apiRole)))

	require.NoError(t, signer.RecordAnswer(t.Context(), paired.HubID, supportAnnouncement(t), admittedAnswer(t)))
	wrote, err := signer.RecordPolicy(t.Context(), paired.HubID, supportPolicy(1_790_000_000_000, 0x01))
	require.NoError(t, err)
	require.Equal(t, pairing.PolicyRecordStored, wrote)

	_, found, err := api.Get(t.Context())
	require.NoError(t, err, "the API role must read what the worker recorded")
	require.True(t, found)

	err = api.RecordAnswer(t.Context(), paired.HubID, supportAnnouncement(t), refusedAnswer(t))
	require.Equal(t, "42501", postgresCode(t, err), "the API role recorded a Hub answer")
	_, err = api.RecordPolicy(t.Context(), paired.HubID, supportPolicy(1_790_000_000_001, 0x02))
	require.Equal(t, "42501", postgresCode(t, err), "the API role recorded a policy")
}

// hasColumnPrivilege answers whether one role holds one privilege on one
// column, granted on the column or on the whole table.
func hasColumnPrivilege(t *testing.T, conn *pgx.Conn, role, table, column, privilege string) bool {
	t.Helper()

	var got bool
	err := conn.QueryRow(
		t.Context(), "SELECT has_column_privilege($1, $2, $3, $4)",
		role, "public."+table, column, privilege,
	).Scan(&got)
	require.NoError(t, err)

	return got
}
