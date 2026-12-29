package postgres_test

import (
	"slices"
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
	signer := connectAsRole(t, testDB, signerRole)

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
	signer := connectAsRole(t, testDB, signerRole)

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
	signer := postgres.NewHubSupportRepo(postgres.NewHandle(connectAsRole(t, testDB, signerRole)))
	api := postgres.NewHubSupportRepo(postgres.NewHandle(connectAsRole(t, testDB, apiRole)))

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

// grantsOf is what one role holds on one table: SELECT on every column or on
// the listed columns alone, the columns it may insert and update, and DELETE.
// Nothing else is held: TRUNCATE, REFERENCES and TRIGGER never are.
type grantsOf struct {
	selects       bool
	selectColumns []string
	insert        []string
	update        []string
	delete        bool
}

func allColumns(t *testing.T, conn *pgx.Conn, table string) []string {
	t.Helper()

	rows, err := conn.Query(t.Context(), `
		SELECT column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = $1
		ORDER BY ordinal_position`, table)
	require.NoError(t, err)
	columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.NotEmpty(t, columns, "table %s", table)

	return columns
}

// The grants on vaults and on the tables of later versions and vault memory,
// read from the catalog for every column of every table, so that a grant on
// a column nobody listed shows up as well as a missing one.
//
//nolint:tparallel // Subtests deliberately share one rollback-only connection per role.
func TestVaultVersionTablesHoldExactlyTheirGrants(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	owner := testDB.owner
	all := func(table string) []string { return allColumns(t, owner, table) }

	grants := map[string]map[string]grantsOf{
		"vaults": {
			apiRole: {selects: true, update: []string{
				"state", "decision", "decision_source", "decision_artifact_bytes", "decision_artifact_hash",
				"decided_at", "updated_at",
			}},
			signerRole: {
				selects: true,
				insert: []string{
					"vault_id", "vault_hash", "state", "manifest_canonical", "received_at", "expires_at",
					"created_at", "updated_at", "root_entry_canonical",
				},
				update: []string{
					"state", "updated_at", "final_sequence", "membership", "restored_from_backup",
					"vault_hash", "manifest_canonical", "received_at", "expires_at", "root_entry_canonical",
				},
				delete: true,
			},
		},
		"vault_versions": {
			apiRole: {selects: true},
			signerRole: {
				selects: true, insert: all("vault_versions"), delete: true,
				update: []string{"status", "entry_canonical", "withdrawal_cause", "bound_to_hash", "status_at"},
			},
		},
		"vault_invitations": {
			apiRole: {selects: true, update: []string{
				"manager_decision", "manager_artifact_bytes", "manager_artifact_hash", "manager_decided_at",
				"revocation_artifact_bytes", "revocation_artifact_hash", "revoked_at", "updated_at",
			}},
			signerRole: {
				selects: true,
				insert: []string{
					"invitation_id", "vault_hash", "vault_id", "expires_at", "received_at", "created_at",
					"updated_at",
				},
				update: []string{
					"node_rejection_bytes", "node_rejection_hash", "node_rejected_at", "expired_at",
					"expiry_notice_canonical", "expiry_notice_at", "updated_at",
				},
				delete: true,
			},
		},
		"vault_known_participants": {
			apiRole:    {selects: true, insert: all("vault_known_participants")},
			signerRole: {selects: true, insert: all("vault_known_participants")},
		},
		"vault_removed_participants": {
			apiRole:    {selects: true},
			signerRole: {selects: true, insert: all("vault_removed_participants")},
		},
		"vault_conflicts": {
			apiRole:    {selects: true},
			signerRole: {selects: true, insert: all("vault_conflicts")},
		},
		"vault_removal_records": {
			apiRole:    {selects: true, insert: all("vault_removal_records")},
			signerRole: {selects: true, delete: true},
		},
		"vault_hash_only_acceptances": {
			apiRole: {selects: true},
			signerRole: {
				selects: true, insert: all("vault_hash_only_acceptances"), update: []string{"sequence"}, delete: true,
			},
		},
		"vault_pending_lineages": {
			apiRole: {},
			signerRole: {
				selects: true, insert: all("vault_pending_lineages"), update: all("vault_pending_lineages"),
				delete: true,
			},
		},
	}

	requireExactGrants(t, owner, grants)
}

// requireExactGrants reads every cell of the grants on the named tables from
// the catalog, for every column of every table and both runtime roles, so
// that a grant on a column nobody listed shows up as well as a missing one.
func requireExactGrants(t *testing.T, owner *pgx.Conn, grants map[string]map[string]grantsOf) {
	t.Helper()

	for table, roles := range grants {
		for role, want := range roles {
			t.Run(table+" "+role, func(t *testing.T) {
				require.Equal(t, want.delete, hasTablePrivilege(t, owner, role, table, "DELETE"), "DELETE")

				for _, privilege := range []string{"TRUNCATE", "REFERENCES", "TRIGGER"} {
					require.False(t, hasTablePrivilege(t, owner, role, table, privilege), privilege)
				}

				for _, column := range allColumns(t, owner, table) {
					require.Equal(t, want.selects || slices.Contains(want.selectColumns, column),
						hasColumnPrivilege(t, owner, role, table, column, "SELECT"), "SELECT(%s)", column)
					require.Equal(t, slices.Contains(want.insert, column),
						hasColumnPrivilege(t, owner, role, table, column, "INSERT"), "INSERT(%s)", column)
					require.Equal(t, slices.Contains(want.update, column),
						hasColumnPrivilege(t, owner, role, table, column, "UPDATE"), "UPDATE(%s)", column)
					require.False(t, hasColumnPrivilege(t, owner, role, table, column, "REFERENCES"),
						"REFERENCES(%s)", column)
				}
			})
		}
	}
}

// statementCase is one statement one role runs, and whether PostgreSQL admits
// it. Every case runs in a transaction that is rolled back.
type statementCase struct {
	name      string
	statement string
	arguments []any
	allowed   bool
}

func runStatementCases(t *testing.T, conn *pgx.Conn, cases []statementCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := execInRollback(t, conn, tc.statement, tc.arguments...)
			if tc.allowed {
				require.NoError(t, err)

				return
			}

			require.Equal(t, "42501", postgresCode(t, err))
		})
	}
}

// versionGrantFixture is a vault with one stored version, one invited
// version and one version without an invitation, for the statements below to
// name.
type versionGrantFixture struct {
	*versionSchema

	vaultID    uuid.UUID
	invitation uuid.UUID
	uninvited  string
	stored     string
}

func newVersionGrantFixture(t *testing.T, testDB *testDatabase) versionGrantFixture {
	t.Helper()

	schema := newVersionSchema(t, testDB)
	vaultID := schema.vault(t, "accepted")
	stored, invitationID := schema.invitedVersion(t, vaultID)

	return versionGrantFixture{
		versionSchema: schema, vaultID: vaultID, invitation: invitationID,
		uninvited: schema.version(t, vaultID, 1, "pending"), stored: stored,
	}
}

func (f versionGrantFixture) participantInsert(t *testing.T, table string) (string, []any) {
	t.Helper()

	switch table {
	case "vault_known_participants":
		return `INSERT INTO vault_known_participants (
				vault_id, signer_id, identity_fingerprint, encryption_fingerprint, seat, origin,
				source_vault_hash, previous_vault_hash, recorded_at
			) VALUES ($1, $2, $3, $4, 'seat-1', 'accepted_proposal', $5, $6, $7)`,
			[]any{f.vaultID, uuid.Must(uuid.NewV7()), randomHash(t), randomHash(t), f.stored, randomHash(t), f.now}
	case "vault_removed_participants":
		return `INSERT INTO vault_removed_participants (
				vault_id, signer_id, identity_fingerprint, encryption_fingerprint, removed_by_vault_hash, recorded_at
			) VALUES ($1, $2, $3, $4, $5, $6)`,
			[]any{f.vaultID, uuid.Must(uuid.NewV7()), randomHash(t), randomHash(t), f.stored, f.now}
	case "vault_conflicts":
		return `INSERT INTO vault_conflicts (
				vault_id, own_vault_hash, conflicting_vault_hash, own_entry_canonical,
				conflicting_entry_canonical, recorded_at
			) VALUES ($1, $2, $3, $4, $5, $6)`,
			[]any{f.vaultID, randomHash(t), randomHash(t), []byte("own entry"), []byte("other entry"), f.now}
	case "vault_removal_records":
		return `INSERT INTO vault_removal_records (vault_id, previous_vault_hash, removing_vault_hash, recorded_at)
			VALUES ($1, $2, $3, $4)`,
			[]any{f.vaultID, randomHash(t), f.uninvited, f.now}
	case "vault_hash_only_acceptances":
		return `INSERT INTO vault_hash_only_acceptances (vault_id, vault_hash, sequence, acceptance_bytes, recorded_at)
			VALUES ($1, $2, NULL, $3, $4)`,
			[]any{f.vaultID, randomHash(t), []byte("own acceptance"), f.now}
	case "vault_pending_lineages":
		return `INSERT INTO vault_pending_lineages (vault_id, last_vault_hash, lineage_canonical, received_at)
			VALUES ($1, $2, $3, $4)`,
			[]any{uuid.Must(uuid.NewV7()), randomHash(t), []byte("lineage"), f.now}
	}

	require.FailNow(t, "no insert for "+table)

	return "", nil
}

func (f versionGrantFixture) versionInsert(t *testing.T) (string, []any) {
	t.Helper()

	return `INSERT INTO vault_versions (
			vault_hash, vault_id, sequence, previous_vault_hash, manifest_canonical, status,
			expires_at, received_at, status_at
		) VALUES ($1, $2, 1, $3, $4, 'pending', $5, $6, $6)`,
		[]any{randomHash(t), f.vaultID, randomHash(t), []byte("later manifest"), f.now.Add(time.Hour), f.now}
}

func (f versionGrantFixture) invitationInsert() (string, []any) {
	return `INSERT INTO vault_invitations (
			invitation_id, vault_hash, vault_id, expires_at, received_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $5, $5)`,
		[]any{uuid.Must(uuid.NewV7()), f.uninvited, f.vaultID, f.now.Add(time.Hour), f.now}
}

// The worker talks to the Hub, so whatever it stores may have been shaped by
// one: it must not be able to place or move a manager's decision on a later
// version, neither when it creates the invitation nor afterwards.
//
//nolint:tparallel // Subtests deliberately share one rollback-only connection per role.
func TestTheSignerCannotStoreAManagerDecision(t *testing.T) {
	t.Parallel()

	fixture := newVersionGrantFixture(t, newTestDatabaseOnShared(t))

	cases := make([]statementCase, 0, 9)
	cases = append(cases, statementCase{
		name: "insert with a manager decision",
		statement: `INSERT INTO vault_invitations (
				invitation_id, vault_hash, vault_id, manager_decision, manager_artifact_bytes,
				manager_artifact_hash, manager_decided_at, expires_at, received_at, created_at, updated_at
			) VALUES ($1, $2, $3, 'accepted', $4, $5, $6, $7, $6, $6, $6)`,
		arguments: []any{
			uuid.Must(uuid.NewV7()), fixture.uninvited, fixture.vaultID, []byte("forged"), randomHash(t), fixture.now,
			fixture.now.Add(time.Hour),
		},
	})

	for _, column := range []string{
		"manager_decision", "manager_artifact_bytes", "manager_artifact_hash", "manager_decided_at",
		"revocation_artifact_bytes", "revocation_artifact_hash", "revoked_at",
	} {
		cases = append(cases, statementCase{
			name:      "update " + column,
			statement: `UPDATE vault_invitations SET ` + column + ` = ` + column + ` WHERE false`,
		})
	}

	statement, arguments := fixture.invitationInsert()
	cases = append(cases, statementCase{
		name: "insert without a decision", statement: statement, arguments: arguments, allowed: true,
	})

	runStatementCases(t, fixture.signer, cases)
}

// The API serves the managers: it must not be able to sign for the node, to
// expire an invitation, to store a version the node never verified or to move
// the node's chain.
//
//nolint:tparallel // Subtests deliberately share one rollback-only connection per role.
func TestTheAPICannotStoreTheNodesRejection(t *testing.T) {
	t.Parallel()

	fixture := newVersionGrantFixture(t, newTestDatabaseOnShared(t))

	cases := make([]statementCase, 0, 9)
	for _, column := range []string{
		"node_rejection_bytes", "node_rejection_hash", "node_rejected_at", "expired_at",
		"expiry_notice_canonical", "expiry_notice_at",
	} {
		cases = append(cases, statementCase{
			name:      "update " + column,
			statement: `UPDATE vault_invitations SET ` + column + ` = ` + column + ` WHERE false`,
		})
	}

	statement, arguments := fixture.versionInsert(t)
	cases = append(cases,
		statementCase{name: "insert a version", statement: statement, arguments: arguments},
		statementCase{
			name:      "update vaults.final_sequence",
			statement: `UPDATE vaults SET final_sequence = 1 WHERE false`,
		},
		statementCase{
			name:      "update the managers' decision",
			statement: `UPDATE vault_invitations SET manager_decision = manager_decision WHERE false`,
			allowed:   true,
		})

	runStatementCases(t, fixture.api, cases)
}

//nolint:tparallel // Subtests deliberately share one rollback-only connection per role.
func TestTheAPICannotDeleteFromAnyNewTable(t *testing.T) {
	t.Parallel()

	fixture := newVersionGrantFixture(t, newTestDatabaseOnShared(t))

	cases := make([]statementCase, 0, len(vaultVersionTables()))
	for _, table := range vaultVersionTables() {
		cases = append(cases, statementCase{
			name: table, statement: `DELETE FROM ` + table + ` WHERE false`,
		})
	}

	runStatementCases(t, fixture.api, cases)
}

// state is generated from the decision columns: no role writes it, so no
// role can show an invitation in a state its columns do not say. Neither
// runtime role holds a grant on it, and PostgreSQL refuses a value for a
// generated column to everyone, the owner included.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestNeitherRoleWritesTheInvitationState(t *testing.T) {
	t.Parallel()

	fixture := newVersionGrantFixture(t, newTestDatabaseOnShared(t))

	for role, conn := range map[string]*pgx.Conn{apiRole: fixture.api, signerRole: fixture.signer, "owner": fixture.owner} {
		t.Run(role, func(t *testing.T) {
			if conn != fixture.owner {
				require.False(t, hasColumnPrivilege(t, fixture.owner, role, "vault_invitations", "state", "INSERT"))
				require.False(t, hasColumnPrivilege(t, fixture.owner, role, "vault_invitations", "state", "UPDATE"))
			}

			_, err := execInRollback(t, conn, `UPDATE vault_invitations SET state = 'accepted' WHERE false`)
			require.Equal(t, "428C9", postgresCode(t, err), "update")

			_, err = execInRollback(t, conn, `
				INSERT INTO vault_invitations (
					invitation_id, vault_hash, vault_id, state, expires_at, received_at, created_at, updated_at
				) VALUES ($1, $2, $3, 'accepted', $4, $5, $5, $5)`,
				uuid.Must(uuid.NewV7()), fixture.uninvited, fixture.vaultID, fixture.now.Add(time.Hour), fixture.now)
			require.Equal(t, "428C9", postgresCode(t, err), "insert")
		})
	}
}

// One admitted and one refused statement for every cell of the grants on the
// later-version and vault memory tables, run under the runtime roles.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestVaultVersionGrantsHoldUnderTheRuntimeRoles(t *testing.T) {
	t.Parallel()

	fixture := newVersionGrantFixture(t, newTestDatabase(t))

	insert := func(table string, allowed bool) statementCase {
		statement, arguments := fixture.participantInsert(t, table)

		return statementCase{name: "insert " + table, statement: statement, arguments: arguments, allowed: allowed}
	}
	read := func(table string, allowed bool) statementCase {
		return statementCase{name: "select " + table, statement: `SELECT 1 FROM ` + table, allowed: allowed}
	}
	update := func(table, column string, allowed bool) statementCase {
		return statementCase{
			name:      "update " + table + "." + column,
			statement: `UPDATE ` + table + ` SET ` + column + ` = ` + column + ` WHERE false`,
			allowed:   allowed,
		}
	}
	remove := func(table string, allowed bool) statementCase {
		return statementCase{
			name: "delete " + table, statement: `DELETE FROM ` + table + ` WHERE false`, allowed: allowed,
		}
	}
	versionSQL, versionArguments := fixture.versionInsert(t)
	invitationSQL, invitationArguments := fixture.invitationInsert()

	t.Run("API", func(t *testing.T) {
		runStatementCases(t, fixture.api, []statementCase{
			read("vaults", true),
			update("vaults", "decision", true),
			update("vaults", "membership", false),
			update("vaults", "root_entry_canonical", false),
			remove("vaults", false),

			read("vault_versions", true),
			{name: "insert vault_versions", statement: versionSQL, arguments: versionArguments},
			update("vault_versions", "status", false),

			read("vault_invitations", true),
			update("vault_invitations", "revoked_at", true),
			{name: "insert vault_invitations", statement: invitationSQL, arguments: invitationArguments},

			read("vault_known_participants", true),
			insert("vault_known_participants", true),
			update("vault_known_participants", "seat", false),

			read("vault_removed_participants", true),
			insert("vault_removed_participants", false),

			read("vault_conflicts", true),
			insert("vault_conflicts", false),

			read("vault_removal_records", true),
			insert("vault_removal_records", true),
			update("vault_removal_records", "removing_vault_hash", false),

			read("vault_hash_only_acceptances", true),
			insert("vault_hash_only_acceptances", false),

			read("vault_pending_lineages", false),
			insert("vault_pending_lineages", false),
		})
	})

	t.Run("signer", func(t *testing.T) {
		runStatementCases(t, fixture.signer, []statementCase{
			update("vaults", "final_sequence", true),
			update("vaults", "membership", true),
			update("vaults", "restored_from_backup", true),
			update("vaults", "vault_hash", true),
			update("vaults", "root_entry_canonical", true),
			remove("vaults", true),
			update("vaults", "decided_at", false),

			read("vault_versions", true),
			{name: "insert vault_versions", statement: versionSQL, arguments: versionArguments, allowed: true},
			update("vault_versions", "status", true),
			update("vault_versions", "manifest_canonical", false),
			update("vault_versions", "sequence", false),
			remove("vault_versions", true),

			read("vault_invitations", true),
			{
				name: "insert vault_invitations", statement: invitationSQL, arguments: invitationArguments,
				allowed: true,
			},
			update("vault_invitations", "node_rejected_at", true),
			update("vault_invitations", "expiry_notice_at", true),
			update("vault_invitations", "vault_hash", false),
			remove("vault_invitations", true),

			read("vault_known_participants", true),
			insert("vault_known_participants", true),
			update("vault_known_participants", "seat", false),
			remove("vault_known_participants", false),

			read("vault_removed_participants", true),
			insert("vault_removed_participants", true),
			update("vault_removed_participants", "removed_by_vault_hash", false),
			remove("vault_removed_participants", false),

			read("vault_conflicts", true),
			insert("vault_conflicts", true),
			update("vault_conflicts", "conflicting_entry_canonical", false),
			remove("vault_conflicts", false),

			read("vault_removal_records", true),
			remove("vault_removal_records", true),
			insert("vault_removal_records", false),
			update("vault_removal_records", "removing_vault_hash", false),

			read("vault_hash_only_acceptances", true),
			insert("vault_hash_only_acceptances", true),
			update("vault_hash_only_acceptances", "sequence", true),
			update("vault_hash_only_acceptances", "acceptance_bytes", false),
			remove("vault_hash_only_acceptances", true),

			read("vault_pending_lineages", true),
			insert("vault_pending_lineages", true),
			update("vault_pending_lineages", "lineage_canonical", true),
			remove("vault_pending_lineages", true),
			{name: "truncate vault_pending_lineages", statement: `TRUNCATE vault_pending_lineages`},
		})
	})
}

// The grants on the tables of recovery keys, backup rounds, copies and pins.
// The signer process stores them all; the API reads what restorability is
// computed from and never a sealed key, a signed announcement or a copy.
//
//nolint:tparallel // Subtests deliberately share one connection.
func TestBackupTablesHoldExactlyTheirGrants(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	owner := testDB.owner
	all := func(table string) []string { return allColumns(t, owner, table) }

	requireExactGrants(t, owner, map[string]map[string]grantsOf{
		"recovery_keys": {
			apiRole:    {selectColumns: []string{"vault_id", "issue", "public_key", "created_at"}},
			signerRole: {selects: true, insert: all("recovery_keys")},
		},
		"recovery_keys_seen": {
			apiRole: {selectColumns: []string{"vault_id", "signer_id", "issue", "held_issues"}},
			signerRole: {
				selects: true, insert: all("recovery_keys_seen"),
				update: []string{
					"issue", "public_key", "held_issues", "announcement_canonical", "announcement_signature",
					"raised_at", "conflict_recorded_at", "updated_at",
				},
			},
		},
		"backup_accounts": {
			apiRole: {selects: true},
			signerRole: {
				selects: true, insert: all("backup_accounts"),
				update: []string{"greatest_round_id", "confirmed_round_id", "confirmed_target", "updated_at"},
			},
		},
		"backup_rounds": {
			apiRole: {selectColumns: []string{
				"account_id", "round_id", "vault_id", "vault_hash", "key_set_hash", "certificate_hash",
				"certificate_file", "state",
			}},
			signerRole: {
				selects: true, insert: all("backup_rounds"), delete: true,
				update: []string{
					"state", "attestation_canonical", "attestation_signature", "attested_at", "result_canonical",
					"confirmed_at",
				},
			},
		},
		"backup_round_keys": {
			apiRole:    {selects: true},
			signerRole: {selects: true, insert: all("backup_round_keys"), delete: true},
		},
		"backup_copies": {
			apiRole:    {selectColumns: []string{"account_id", "round_id", "seat", "signer_id", "backup_hash"}},
			signerRole: {selects: true, insert: all("backup_copies"), delete: true},
		},
		"backup_pins": {
			apiRole:    {},
			signerRole: {selects: true, insert: all("backup_pins"), update: []string{"mismatch_recorded_at"}},
		},
	})
}

// The tables of transfers are the signer process's alone, and the API holds
// no grant on them. A history row is never rewritten or deleted. A try is
// admitted, replaced, aborted and swept, and only its attestations are ever
// written after it was stored; an answer is stored and goes only with its
// try. A restored share is stored, deleted when a later one replaces it,
// and otherwise only detached from its try. A cached own public share is
// stored once and never rewritten or deleted. A self-test changes only its
// lifecycle and goes only with its try; a count is taken, started again
// with the key epoch of the try that takes it, and swept. An acceptance
// row's mark is raised in place, never moved to another vault, and the row
// is never deleted.
//
//nolint:tparallel // Subtests deliberately share one connection.
func TestTransferTablesHoldExactlyTheirGrants(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	owner := testDB.owner

	requireExactGrants(t, owner, map[string]map[string]grantsOf{
		"account_history": {
			apiRole:    {},
			signerRole: {selects: true, insert: allColumns(t, owner, "account_history")},
		},
		"transfer_tries": {
			apiRole: {},
			signerRole: {
				selects: true, insert: allColumns(t, owner, "transfer_tries"), delete: true,
				update: []string{
					"attestation_canonical", "attestation_signature", "attested_at",
					"key_attestation_canonical", "key_attestation_signature", "key_attested_at",
				},
			},
		},
		"transfer_answers": {
			apiRole:    {},
			signerRole: {selects: true, insert: allColumns(t, owner, "transfer_answers")},
		},
		"restored_shares": {
			apiRole: {},
			signerRole: {
				selects: true, insert: allColumns(t, owner, "restored_shares"), delete: true,
				update: []string{"attempt_id"},
			},
		},
		"own_public_shares": {
			apiRole:    {},
			signerRole: {selects: true, insert: allColumns(t, owner, "own_public_shares")},
		},
		"account_acceptances": {
			apiRole: {},
			signerRole: {
				selects: true, insert: allColumns(t, owner, "account_acceptances"),
				update: []string{"key_epoch", "certificate_hash", "acceptance_bytes", "acceptance_hash", "accepted_at"},
			},
		},
		"account_acceptance_counts": {
			apiRole: {},
			signerRole: {
				selects: true, insert: allColumns(t, owner, "account_acceptance_counts"),
				update: []string{"accepted", "expires_at", "updated_at"},
			},
		},
		"transfer_self_tests": {
			apiRole: {},
			signerRole: {
				selects: true, insert: allColumns(t, owner, "transfer_self_tests"),
				update: []string{
					"state", "response_bytes", "response_hash", "error_code", "error_detail", "started_at",
					"ended_at", "updated_at",
				},
			},
		},
		"transfer_self_test_counts": {
			apiRole: {},
			signerRole: {
				selects: true, insert: allColumns(t, owner, "transfer_self_test_counts"), delete: true,
				update: []string{"key_epoch", "started", "expires_at", "updated_at"},
			},
		},
	})
}

// The signer process writes the account row's projection and, for the
// switch to a later certificate, its manifest; the vault binding, address
// format, family and suite stay as the account was admitted. The API process
// reads the row and writes none of it.
//
//nolint:tparallel // Subtests deliberately share one connection.
func TestTheSignerRewritesTheManifestOfItsAccounts(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	owner := testDB.owner

	requireExactGrants(t, owner, map[string]map[string]grantsOf{
		"accounts": {
			apiRole: {selects: true},
			signerRole: {
				selects: true, insert: allColumns(t, owner, "accounts"),
				update: []string{
					"state", "key_epoch", "manifest_canonical", "account_manifest_hash", "public_key", "address",
					"active_certificate_hash", "failure_code", "updated_at",
				},
			},
		},
	})
}

// A recovery key is the node's own and is kept as it was issued: neither
// runtime role may rewrite or delete one, and only the signer process stores
// one.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestNoRoleUpdatesOrDeletesARecoveryKey(t *testing.T) {
	t.Parallel()

	fixture := newBackupFixture(t, newTestDatabaseOnShared(t))
	vaultID := fixture.vault(t, "accepted")
	statement, arguments := fixture.recoveryKeyInsert(t, vaultID, 1)

	for role, conn := range map[string]*pgx.Conn{apiRole: fixture.api, signerRole: fixture.signer} {
		t.Run(role, func(t *testing.T) {
			columns := allColumns(t, fixture.owner, "recovery_keys")
			cases := make([]statementCase, 0, 2+len(columns))
			cases = append(cases,
				statementCase{name: "delete", statement: `DELETE FROM recovery_keys WHERE false`},
				statementCase{name: "insert", statement: statement, arguments: arguments, allowed: role == signerRole},
			)
			for _, column := range columns {
				cases = append(cases, statementCase{
					name:      "update " + column,
					statement: `UPDATE recovery_keys SET ` + column + ` = ` + column + ` WHERE false`,
				})
			}

			runStatementCases(t, conn, cases)
		})
	}
}
