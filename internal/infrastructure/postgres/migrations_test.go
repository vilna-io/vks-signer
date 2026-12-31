package postgres_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

const (
	apiRole    = "vks_signer_api"
	signerRole = "vks_signer_signer"
)

func currentProductTables() []string {
	tables := append(
		productTables(),
		"auth_settings", "auth_users", "auth_sessions", "auth_totp", "rpc_sources", "hub_support",
		"account_acceptances", "account_acceptance_counts",
	)
	tables = append(tables, vaultVersionTables()...)
	tables = append(tables, transferTables()...)
	slices.Sort(tables)

	return tables
}

func productTables() []string {
	return []string{
		"account_certificates",
		"account_epochs",
		"accounts",
		"audit_events",
		"ceremony_attempts",
		"hub_pairing",
		"key_material",
		"settings",
		"signer_identity",
		"transactions",
		"vaults",
	}
}

// vaultVersionTables are the tables of later vault versions, their
// invitations and what the node remembers about a vault.
func vaultVersionTables() []string {
	return []string{
		"vault_versions",
		"vault_invitations",
		"vault_known_participants",
		"vault_removed_participants",
		"vault_conflicts",
		"vault_removal_records",
		"vault_pending_lineages",
	}
}

// transferTables are the tables of transfers of accounts to this node: the
// final certificates of accounts the node verified, held or not, the tries
// it admitted, the shares a seat's new holder holds, the cache of its own
// public shares, and the self-tests of tries with their counts.
func transferTables() []string {
	return []string{
		"account_history",
		"own_public_shares",
		"restored_shares",
		"transfer_self_test_counts",
		"transfer_self_tests",
		"transfer_tries",
	}
}

// testDatabase is the database a test runs on: a copy of its own (clone), or
// the package's shared database (shared), on which a test reads and writes
// only rows under keys it minted. Exactly one of the two is set.
type testDatabase struct {
	// clone is the pgtest handle of a copy of the test's own: the
	// insert-barrier helpers take it, and every further connection to the
	// copy is opened through it.
	clone *pgtest.Database
	// shared is the package's shared database; every connection to it is a
	// pool of the test's own.
	shared *pgtest.SharedDatabase
	name   string
	owner  *pgx.Conn
}

// TestSchemaRoundTrips verifies that rolling back all migrations removes the
// product tables and reapplying them restores the current table set.
func TestSchemaRoundTrips(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	require.Equal(t, currentProductTables(), publicTables(t, testDB.owner))

	testDB.clone.Migrate(t, "down", "-all")
	require.Empty(t, publicTables(t, testDB.owner), "the down migration left product objects behind")

	testDB.clone.Migrate(t, "up")
	require.Equal(t, currentProductTables(), publicTables(t, testDB.owner))
}

func publicTables(t *testing.T, conn *pgx.Conn) []string {
	t.Helper()

	rows, err := conn.Query(t.Context(), `
		SELECT tablename
		FROM pg_catalog.pg_tables
		WHERE schemaname = 'public'
		  AND tablename <> 'schema_migrations'
		ORDER BY tablename`)
	require.NoError(t, err)

	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)

	return tables
}

// The kind check admits every kind a linked family publishes, the sponsored
// ones included, and refuses any other on a row a manager may decide.
func TestTransactionsAdmitTheSponsoredKinds(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	now := time.Date(2026, time.September, 11, 12, 0, 0, 0, time.UTC)

	vaultID := uuid.Must(uuid.NewV7())
	require.NoError(t, insertRawVault(t, testDB.owner, vaultID, '6', now))
	accountID, err := insertAccount(t, testDB.owner, vaultID, now)
	require.NoError(t, err)

	insert := func(kind string) error {
		return inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			_, execErr := tx.Exec(t.Context(), `
				INSERT INTO transactions (
					intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes,
					intent_hash, view, received_at, expires_at, created_at, updated_at
				) VALUES ($1, $2, 0, $3, 'eip155:11155111', 'pending_decision', $4, $5,
					'{}'::jsonb, $6, $7, $6, $6)`,
				uuid.Must(uuid.NewV7()), accountID, kind,
				[]byte("exact intent"), hashValue('6'), now, now.Add(time.Hour))

			return execErr
		})
	}

	for _, kind := range []string{
		"transfer", "erc20_transfer", "erc20_approve",
		"delegation", "sponsor_envelope", "sponsor_delegation",
	} {
		require.NoError(t, insert(kind), "kind %q is one a linked family publishes", kind)
	}

	require.Equal(t, "23514", postgresCode(t, insert("nonce_init")),
		"a kind no linked family publishes crossed the database boundary")
}

// Executable intent kinds are allowlisted, but terminal ingress refusals may
// retain unsupported announced kinds. Test both paths against the real CHECK
// constraint; byte-length and text bounds still apply to refused rows.
func TestARefusalIsRecordedUnderAnyKindAndBoundsThatKind(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	now := time.Date(2026, time.September, 11, 12, 0, 0, 0, time.UTC)

	vaultID := uuid.Must(uuid.NewV7())
	require.NoError(t, insertRawVault(t, testDB.owner, vaultID, '7', now))
	accountID, err := insertAccount(t, testDB.owner, vaultID, now)
	require.NoError(t, err)

	insert := func(kind, state string, failureCode *string) error {
		return inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			_, execErr := tx.Exec(t.Context(), `
				INSERT INTO transactions (
					intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes,
					intent_hash, view, failure_code, received_at, expires_at, created_at, updated_at
				) VALUES ($1, $2, 0, $3, 'eip155:11155111', $4, $5, $6,
					'{}'::jsonb, $7, $8, $9, $8, $8)`,
				uuid.Must(uuid.NewV7()), accountID, kind, state,
				[]byte("exact intent"), hashValue('7'), failureCode, now, now.Add(time.Hour))

			return execErr
		})
	}

	refused := func(kind string) error {
		code := "INTENT_INVALID"

		return insert(kind, "failed", &code)
	}

	require.NoError(t, refused("wat"),
		"a refusal of a kind no family builds could not be recorded, which is the redelivery loop")
	require.Equal(t, "23514", postgresCode(t, insert("wat", "pending_decision", nil)),
		"a kind no linked family publishes was left decidable by a manager")

	// The bound is on every row: the kind of a refused intent is a string the
	// hub chose, and the column would otherwise take whatever it sent. It is
	// read from the domain rather than written out, because the announce path
	// refuses an over-long kind at the door against the same constant -- a
	// bound that lived only here would turn that refusal into a failed INSERT
	// and leave the control due (transaction.MaxKindLength).
	require.Equal(t, "23514",
		postgresCode(t, refused(strings.Repeat("w", transactiondomain.MaxKindLength+1))),
		"an announced kind longer than the column's bound was stored")
	require.NoError(t, refused(strings.Repeat("w", transactiondomain.MaxKindLength)))
	require.Equal(t, "23514", postgresCode(t, refused("")), "an empty kind was stored")

	// The UNIT is bytes on both sides: octet_length here, Go's own len() at
	// the door. A kind of MaxKindLength two-byte runes is twice the bound in
	// bytes and the column refuses it; char_length would have stored it while
	// the door refused it, which is a door stricter than the column it exists
	// to protect. The mirror image is the same string halved: at the bound in
	// bytes, and stored.
	require.Equal(t, "23514",
		postgresCode(t, refused(strings.Repeat("\u00e9", transactiondomain.MaxKindLength))),
		"the column counted characters where the announce door counts bytes")
	require.NoError(t, refused(strings.Repeat("\u00e9", transactiondomain.MaxKindLength/2)),
		"a multi-byte kind exactly at the byte bound was refused")

	// The half of "storable" no arm here could ever admit, pinned as the
	// reason the announce door carries it alone (transaction.CheckKind):
	// PostgreSQL answers a NUL or an invalid UTF-8 sequence with 22021 while
	// DECODING the parameter, not with 23514 from a constraint. There is no
	// row, no audit event and nothing to answer a redelivery from -- so a kind
	// like this has to be refused before it is ever handed to the database.
	require.Equal(t, "22021", postgresCode(t, refused("wat\x00")),
		"a NUL in the kind was answered by a constraint rather than by the decoder")
	require.Equal(t, "22021", postgresCode(t, refused("wat\xff")),
		"invalid UTF-8 in the kind was answered by a constraint rather than by the decoder")
}

// The view check refuses a viewed Bitcoin row without its vsize, and a Tron
// row without its signed reference fields, while a refused row passes.
// Fixtures use the actual storage envelope, with family and vsize inside
// body, so the check is exercised against the persisted shape rather than a
// flat approximation.
func TestABitcoinViewWithoutItsVsizeIsRefused(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	now := time.Date(2026, time.September, 13, 12, 0, 0, 0, time.UTC)

	vaultID := uuid.Must(uuid.NewV7())
	require.NoError(t, insertRawVault(t, testDB.owner, vaultID, '9', now))
	accountID, err := insertAccount(t, testDB.owner, vaultID, now)
	require.NoError(t, err)

	insert := func(chainGID, body string) error {
		params, err := encode.New().TransactionInsert(
			storedRow(accountID, chainGID, viewedView(body), now))
		require.NoError(t, err)

		return inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			_, execErr := tx.Exec(t.Context(), `
				INSERT INTO transactions (
					intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes,
					intent_hash, view, received_at, expires_at, created_at, updated_at
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
				params.IntentID, params.AccountID, params.KeyEpoch, params.Kind, params.ChainGid,
				params.State, params.IntentBytes, params.IntentHash, params.View,
				params.ReceivedAt, params.ExpiresAt, params.CreatedAt, params.UpdatedAt)

			return execErr
		})
	}

	insertRefused := func() error {
		refused := storedRow(accountID, bip122Testnet4, transactiondomain.StoredView{}, now)
		refused.State = transactiondomain.StateFailed
		refused.FailureCode = nullReasonIntentInvalid()
		params, err := encode.New().TransactionInsert(refused)
		require.NoError(t, err)

		return inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			_, execErr := tx.Exec(t.Context(), `
				INSERT INTO transactions (
					intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes,
					intent_hash, view, failure_code, received_at, expires_at, created_at, updated_at
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
				params.IntentID, params.AccountID, params.KeyEpoch, params.Kind, params.ChainGid,
				params.State, params.IntentBytes, params.IntentHash, params.View, params.FailureCode,
				params.ReceivedAt, params.ExpiresAt, params.CreatedAt, params.UpdatedAt)

			return execErr
		})
	}

	require.Equal(t, "23514", postgresCode(t, insert(bip122Testnet4, bitcoinActionViewBody(""))),
		"a bitcoin action without its vsize crossed the database boundary")
	require.Equal(t, "23514", postgresCode(t, insert(bip122Testnet4, bitcoinViewBodyWithVsize())),
		"a flat Bitcoin projection bypassed the nested action guard")
	require.NoError(t, insert(bip122Testnet4, bitcoinActionViewBody(`,"vsize":209`)),
		"presence is the rule; the value's worth is the contract decoder's business")

	require.NoError(t, insert("eip155:11155111", `{"family":"evm"}`),
		"the CHECK named a family it does not serve")
	require.Equal(t, "23514", postgresCode(t, insert("tron:3448148188", `{"family":"tron"}`)),
		"a Tron projection without signed reference fields crossed the database boundary")
	require.NoError(
		t,
		insert(
			"tron:3448148188",
			`{"family":"tron","ref_block_bytes":"0102","ref_block_hash":"030405060708090a","timestamp_unix_ms":0,"expiration_unix_ms":1}`,
		),
	)

	// And a refused row: its envelope carries body null, which extracts to SQL NULL at any depth, so the first arm passes
	// and the second is never reached.
	require.NoError(t, insertRefused(), "a refused row's body-null envelope was taken for a bitcoin view")
}

// bip122Testnet4 is the chain id of every bitcoin fixture in this file. The
// family the check goes on is read off the stored body, never off the chain
// id -- the distinction the refused bip122 row exists to hold.
const bip122Testnet4 = "bip122:00000000da84f2bafbbc53dee25a72ae"

// storedRow is one transaction row as the announce path would have written
// it: the fixture account's axes, the intent identity the other fixtures
// use, and the view handed in. The view column's bytes are the encoder's
// work, not this file's.
func storedRow(
	accountID uuid.UUID, chainGID string, view transactiondomain.StoredView, now time.Time,
) *transactiondomain.Transaction {
	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(uuid.Must(uuid.NewV7())),
		AccountID:   ids.AccountID(accountID),
		Kind:        protocol.IntentKind("transfer"),
		ChainGID:    chainGID,
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: []byte("exact intent"),
		IntentHash:  hashValue('8'),
		View:        view,
		ReceivedAt:  now,
		ExpiresAt:   now.Add(time.Hour),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
}

// viewedView is a viewed intent's view: the transfer kind, the
// broadcast-ready form, the plan's one digest, and the family's own body.
// The digest's content is read by no query here; its 32 bytes are the shape
// every family's plan carries.
func viewedView(body string) transactiondomain.StoredView {
	return transactiondomain.StoredView{
		Kind:    protocol.IntentKind("transfer"),
		Form:    chain.FormTransaction,
		Digests: [][]byte{make([]byte, 32)},
		Body:    []byte(body),
	}
}

func bitcoinActionViewBody(vsizeMember string) string {
	return `{"family":"bitcoin","network":"testnet4 (` + bip122Testnet4 + `)","action":{` +
		`"kind":"transfer","version":2,"lock_time":0,` +
		`"inputs":[{"txid":"` + strings.Repeat("a", 64) + `","vout":0,"amount":"150000",` +
		`"script_pubkey":"0014751e76e8199196d454941c45d1b3a323f1433bd6","sequence":4294967293}],` +
		`"outputs":[{"address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","amount":"100000",` +
		`"script_pubkey":"0014751e76e8199196d454941c45d1b3a323f1433bd6"}],` +
		`"fee":"50000"` + vsizeMember + `}}`
}

// bitcoinViewBody is a flat Bitcoin body, a shape no family writes: the view
// check refuses it, since a Bitcoin view nests its fields under its action.
func bitcoinViewBody(vsizeMember string) string {
	return `{"family":"bitcoin",` +
		`"inputs":[{"txid":"` + strings.Repeat("a", 64) + `","vout":0,"value":"150000",` +
		`"script":"0014751e76e8199196d454941c45d1b3a323f1433bd6"}],` +
		`"outputs":[{"address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","value":"100000"}],` +
		`"fee":"50000",` + vsizeMember + `"network":"testnet4 (` + bip122Testnet4 + `)"}`
}

// bitcoinViewBodyWithVsize is the flat body with its vsize, refused all the
// same.
func bitcoinViewBodyWithVsize() string {
	return bitcoinViewBody(`"vsize":209,`)
}

// nullReasonIntentInvalid hands the row the ingress refusal's own failure code
// -- the one transactions_kind_check exempts a terminal row under.
func nullReasonIntentInvalid() null.Null[string] {
	return null.From(transactiondomain.ReasonIntentInvalid)
}

//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only database connection.
func TestFreshSchema(t *testing.T) {
	t.Parallel()

	testDB := newEmptyTestDatabase(t)
	testDB.clone.Migrate(t, "up")

	tables := publicTables(t, testDB.owner)
	require.Equal(t, currentProductTables(), tables)

	forbiddenTables := []string{
		"activities",
		"activity",
		"commands",
		"hubs",
		"inbox",
		"mpc_lease",
		"outbox",
		"processed_messages",
		"transaction_attempt_adoptions",
	}
	for _, table := range forbiddenTables {
		require.NotContains(t, tables, table)
	}

	// No domain column hides application state in a default. The sanctioned
	// exceptions are the Hub-owned columns of settings (whose defaults ARE the
	// privilege boundary -- the api role's INSERT names only its own columns,
	// so the Hub-owned half of a fresh row must come from somewhere the api
	// role cannot write), the manager's admission ceiling, and the two vault
	// columns the signer's insert does not name: the defaults are what it
	// means by a vault it stores, a first version with this node as a member.
	var defaults int
	err := testDB.owner.QueryRow(t.Context(), `
		SELECT count(*)
		FROM information_schema.columns
		WHERE table_schema = 'public'
		  AND table_name = ANY($1::text[])
		  AND column_default IS NOT NULL
		  AND NOT (table_name = 'settings' AND column_name IN ('hub_name', 'hub_name_status', 'max_accounts'))
		  AND NOT (table_name = 'vaults' AND column_name IN ('final_sequence', 'membership'))`,
		append(productTables(), vaultVersionTables()...)).Scan(&defaults)
	require.NoError(t, err)
	require.Zero(t, defaults, "domain columns must not hide application state in defaults")

	require.Equal(t, "''::text", columnDefault(t, testDB.owner, "settings", "hub_name"))
	require.Equal(t, "'unknown'::text", columnDefault(t, testDB.owner, "settings", "hub_name_status"))
	require.Equal(t, "1000", columnDefault(t, testDB.owner, "settings", "max_accounts"))
	require.Equal(t, "0", columnDefault(t, testDB.owner, "vaults", "final_sequence"))
	require.Equal(t, "'member'::text", columnDefault(t, testDB.owner, "vaults", "membership"))

	for _, constraint := range []string{
		"signer_identity_singleton_key",
		"signer_identity_singleton_check",
		"signer_identity_party_name_check",
		"hub_pairing_singleton_key",
		"hub_pairing_singleton_check",
		"settings_singleton_key",
		"settings_singleton_check",
		"settings_name_length_check",
		"settings_hub_name_status_check",
		"settings_max_accounts_check",
		"vaults_vault_hash_key",
		"vaults_lifecycle_shape_check",
		"accounts_active_projection_check",
		"account_epochs_pkey",
		"account_epochs_failure_shape_check",
		"key_material_pkey",
		"account_certificates_pkey",
		"account_certificates_identity_key",
		"ceremony_attempts_adoption_identity_key",
		"ceremony_attempts_lifecycle_shape_check",
		"transactions_lifecycle_shape_check",
		"transactions_signing_attempt_bundle_check",
		"audit_events_signer_sequence_key",
		"audit_events_chain_origin_check",
		"accounts_active_epoch_fkey",
		"accounts_active_certificate_fkey",
		"vaults_final_sequence_check",
		"vaults_membership_check",
		"vaults_final_sequence_shape_check",
		"vaults_joined_sequence_check",
		"vault_versions_vault_id_vault_hash_key",
		"vault_versions_pkey",
		"vault_versions_vault_fkey",
		"vault_versions_shape_check",
		"vault_invitations_pkey",
		"vault_invitations_vault_hash_key",
		"vault_invitations_version_fkey",
		"vault_invitations_vault_fkey",
		"vault_invitations_manager_shape_check",
		"vault_invitations_node_shape_check",
		"vault_invitations_one_decision_check",
		"vault_invitations_revocation_shape_check",
		"vault_invitations_expired_shape_check",
		"vault_invitations_expiry_notice_shape_check",
		"vault_known_participants_pkey",
		"vault_known_participants_vault_fkey",
		"vault_known_participants_previous_shape_check",
		"vault_removed_participants_pkey",
		"vault_removed_participants_vault_fkey",
		"vault_conflicts_pkey",
		"vault_conflicts_vault_fkey",
		"vault_conflicts_distinct_check",
		"vault_removal_records_pkey",
		"vault_removal_records_version_fkey",
		"vault_removal_records_vault_fkey",
		"vault_pending_lineages_pkey",
		"vault_pending_lineages_bytes_check",
	} {
		assertConstraintExists(t, testDB.owner, constraint)
	}
	for _, index := range []string{
		"vaults_page_idx",
		"vaults_expiry_sweep_idx",
		"transactions_expiry_sweep_idx",
		"accounts_page_idx",
		"account_epochs_one_active_per_account_key",
		"key_material_one_active_per_account_key",
		"ceremony_attempts_due_idx",
		"transactions_signing_attempt_key",
		"transactions_page_idx",
		"audit_events_page_idx",
		"vault_versions_one_final_per_depth_key",
		"vault_versions_predecessor_idx",
		"vault_invitations_page_idx",
		"vault_invitations_due_idx",
		"vault_known_participants_identity_idx",
		"vault_known_participants_encryption_idx",
		"vault_pending_lineages_received_idx",
	} {
		assertIndexExists(t, testDB.owner, index)
	}

	now := time.Date(2026, time.September, 6, 12, 0, 0, 0, time.UTC)

	t.Run("signer identity derives its party name from its id", func(t *testing.T) {
		assertSignerIdentityPartyName(t, testDB.owner, now)
	})
	t.Run("audit event payload hash", func(t *testing.T) {
		assertAuditEventPayloadHash(t, testDB.owner, now)
	})

	hubID := uuid.Must(uuid.NewV7())
	_, err = testDB.owner.Exec(t.Context(), `
		INSERT INTO hub_pairing (
			singleton, hub_id, identity_public_key, identity_fingerprint,
			endpoint, session_generation, paired_at, created_at, updated_at
		) VALUES (true, $1, $2, $3, $4, 0, $5, $5, $5)`,
		hubID, []byte("hub identity key"), hashValue('a'), "https://hub.example", now)
	require.NoError(t, err)

	_, err = testDB.owner.Exec(t.Context(), `
		INSERT INTO hub_pairing (
			singleton, hub_id, identity_public_key, identity_fingerprint,
			endpoint, session_generation, paired_at, created_at, updated_at
		) VALUES (true, $1, $2, $3, $4, 0, $5, $5, $5)`,
		uuid.Must(uuid.NewV7()), []byte("other key"), hashValue('b'), "https://other.example", now)
	require.Equal(t, "23505", postgresCode(t, err), "hub pairing must be a database singleton")

	vaultID := uuid.Must(uuid.NewV7())
	_, err = testDB.owner.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical, received_at, expires_at,
			created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		vaultID, hashValue('c'), []byte("manifest canonical"), now, now.Add(time.Hour))
	require.NoError(t, err)

	_, err = testDB.owner.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical, received_at, expires_at,
			created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		uuid.Must(uuid.NewV7()), hashValue('c'), []byte("same manifest re-announced"),
		now, now.Add(time.Hour))
	require.Equal(t, "23505", postgresCode(t, err), "one vault hash maps to exactly one row")

	accountID, err := insertAccount(t, testDB.owner, vaultID, now)
	require.NoError(t, err, "an account and its first epoch are born in one transaction")

	assertAccountProjectionConstraints(t, testDB.owner, vaultID, accountID, now)

	// Each matrix below mounts an account of its own, and each therefore gets
	// a vault of its own: accounts_one_provisioning_per_vault_key admits one
	// unfinished account per vault, and a shared vault would answer every
	// matrix with that index instead of the constraint it is about.
	assertEpochUniqueness(t, testDB.owner, freshVault(t, testDB.owner, now), now)
	assertMaterialAndCertificateShape(t, testDB.owner, accountID, now)

	assertVaultLifecycleMatrix(t, testDB.owner, now)
	assertCeremonyLifecycleMatrix(t, testDB.owner, freshVault(t, testDB.owner, now), now)
	assertTransactionLifecycleMatrix(t, testDB.owner, freshVault(t, testDB.owner, now), now)
	assertRelationalIdentityConstraints(t, testDB.owner, now)
}

// insertAccount writes the account row and its first epoch row inside one
// COMMITTED transaction: the pair is a creation-order circle under
// accounts_active_epoch_fkey, which is DEFERRABLE INITIALLY DEFERRED exactly
// for this write. The rows persist, because everything that comes later --
// projection probes, material, ceremonies, transactions -- is mounted on this
// account.
// The account lands on key epoch zero: every fixture in this file mounts on
// a first epoch, and a nonzero one would need the epoch rows no probe here
// reads.
func insertAccount(
	t *testing.T,
	conn *pgx.Conn,
	vaultID uuid.UUID,
	now time.Time,
) (uuid.UUID, error) {
	t.Helper()

	tx, err := conn.Begin(t.Context())
	if err != nil {
		return uuid.Nil, err
	}

	accountID, insertErr := insertAccountInTx(t, tx, vaultID, 0, now)
	if insertErr != nil {
		require.NoError(t, tx.Rollback(context.WithoutCancel(t.Context())))

		return uuid.Nil, insertErr
	}
	commitErr := tx.Commit(t.Context())
	if commitErr != nil {
		return uuid.Nil, commitErr
	}

	return accountID, nil
}

func insertAccountInTx(
	t *testing.T,
	tx pgx.Tx,
	vaultID uuid.UUID,
	keyEpoch int64,
	now time.Time,
) (uuid.UUID, error) {
	t.Helper()

	accountID := uuid.Must(uuid.NewV7())
	_, err := tx.Exec(t.Context(), `
		INSERT INTO accounts (
			account_id, vault_id, address_format, chain_family, suite, key_epoch,
			state, manifest_canonical, account_manifest_hash, created_at, updated_at
		) VALUES ($1, $2, 'evm', 'evm', 'cb-mpc/ecdsa-mp-ac/v1', $3, 'provisioning', $4, $5, $6, $6)`,
		accountID, vaultID, keyEpoch, []byte("account manifest canonical"), bareDigest('a'), now)
	if err != nil {
		return uuid.Nil, err
	}

	_, err = tx.Exec(t.Context(), `
		INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, $2, 'preparing', $3, $3)`, accountID, keyEpoch, now)
	if err != nil {
		return uuid.Nil, err
	}

	return accountID, nil
}

func assertSignerIdentityPartyName(t *testing.T, conn *pgx.Conn, now time.Time) {
	t.Helper()

	signerID := uuid.Must(uuid.NewV7())
	_, err := conn.Exec(t.Context(), `
		INSERT INTO signer_identity (
			singleton, signer_id, party_name, identity_public_key, identity_fingerprint,
			encryption_public_key, encryption_fingerprint, sealed_identity_key,
			sealed_encryption_key, created_at, updated_at
		) VALUES (true, $1, $2, $3, $4, $5, $6, $7, $8, $9, $9)`,
		signerID, "urn:vks:signer:"+uuid.Must(uuid.NewV7()).String(), []byte("identity public key"),
		hashValue('4'), []byte("encryption public key"), hashValue('5'),
		[]byte("sealed identity key"), []byte("sealed encryption key"), now)
	require.Equal(t, "23514", postgresCode(t, err), "the party name must be derived from the stored signer id")

	_, err = conn.Exec(t.Context(), `
		INSERT INTO signer_identity (
			singleton, signer_id, party_name, identity_public_key, identity_fingerprint,
			encryption_public_key, encryption_fingerprint, sealed_identity_key,
			sealed_encryption_key, created_at, updated_at
		) VALUES (true, $1, $2, $3, $4, $5, $6, $7, $8, $9, $9)`,
		signerID, "urn:vks:signer:"+signerID.String(), []byte("identity public key"),
		hashValue('4'), []byte("encryption public key"), hashValue('5'),
		[]byte("sealed identity key"), []byte("sealed encryption key"), now)
	require.NoError(t, err)
}

func assertAuditEventPayloadHash(t *testing.T, conn *pgx.Conn, now time.Time) {
	t.Helper()

	var signerID uuid.UUID
	err := conn.QueryRow(t.Context(), "SELECT signer_id FROM signer_identity LIMIT 1").Scan(&signerID)
	require.NoError(t, err)

	vaultID := uuid.Must(uuid.NewV7())
	_, err = conn.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical, received_at, expires_at,
			created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		vaultID, hashValue('6'), []byte("audit subject vault"), now, now.Add(time.Hour))
	require.NoError(t, err)

	_, err = conn.Exec(t.Context(), `
		INSERT INTO audit_events (
			actor_kind, event_id, signer_id, vault_id, account_id, sequence, previous_event_hash,
			event_type, event_payload_hash, canonical_bytes, canonical_hash,
			identity_signature, created_at, updated_at
		) VALUES ('system', $1, $2, $3, NULL, 0, NULL, 'signer_initialized', '', $4, $5, $6, $7, $7)`,
		uuid.Must(uuid.NewV7()), signerID, vaultID, []byte("exact initialized event"),
		hashValue('7'), []byte("identity signature"), now)
	require.NoError(t, err, "a no-payload event must persist an exact empty hash")
	require.Equal(t, "signer_initialized", lowercaseVocabulary(t, conn),
		"the audit vocabulary this signer writes is its own lowercase one")

	_, err = conn.Exec(t.Context(), `
		INSERT INTO audit_events (
			actor_kind, event_id, signer_id, sequence, previous_event_hash, event_type,
			event_payload_hash, canonical_bytes, canonical_hash, identity_signature,
			created_at, updated_at
		) VALUES ('system', $1, $2, 1, $3, 'vault_accepted', $4, $5, $6, $7, $8, $8)`,
		uuid.Must(uuid.NewV7()), signerID, hashValue('7'), "sha256:"+
			strings.Repeat("a", 63), []byte("malformed event"), hashValue('8'),
		[]byte("identity signature"), now)
	require.Equal(t, "23514", postgresCode(t, err), "a short digest must not pass for a payload hash")

	_, err = conn.Exec(t.Context(), `
		INSERT INTO audit_events (
			actor_kind, event_id, signer_id, sequence, previous_event_hash, event_type,
			event_payload_hash, canonical_bytes, canonical_hash, identity_signature,
			created_at, updated_at
		) VALUES ('system', $1, $2, 1, $3, 'vault_accepted', $4, $5, $6, $7, $8, $8)`,
		uuid.Must(uuid.NewV7()), signerID, hashValue('7'), "not-a-canonical-hash",
		[]byte("malformed event"), hashValue('8'), []byte("identity signature"), now)
	require.Equal(t, "23514", postgresCode(t, err))

	_, err = conn.Exec(t.Context(), `
		INSERT INTO audit_events (
			actor_kind, event_id, signer_id, sequence, previous_event_hash, event_type,
			event_payload_hash, canonical_bytes, canonical_hash, identity_signature,
			created_at, updated_at
		) VALUES ('system', $1, $2, 1, $3, 'vault_accepted', $4, $5, $6, $7, $8, $8)`,
		uuid.Must(uuid.NewV7()), signerID, hashValue('7'), "sha256:"+strings.ToUpper(strings.Repeat("a", 64)),
		[]byte("uppercase digest"), hashValue('8'), []byte("identity signature"), now)
	require.Equal(t, "23514", postgresCode(t, err), "an uppercase digest is not the canonical spelling")
}

func lowercaseVocabulary(t *testing.T, conn *pgx.Conn) string {
	t.Helper()

	var eventType string
	err := conn.QueryRow(t.Context(),
		"SELECT event_type FROM audit_events WHERE event_type = 'signer_initialized' LIMIT 1",
	).Scan(&eventType)
	require.NoError(t, err)

	return eventType
}

func assertAccountProjectionConstraints(
	t *testing.T,
	conn *pgx.Conn,
	vaultID uuid.UUID,
	accountID uuid.UUID,
	now time.Time,
) {
	t.Helper()

	assertRollbackPostgresCode(
		t, conn, "an active account requires its full projection", "23514", func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `
				UPDATE accounts SET state = 'active', updated_at = $2 WHERE account_id = $1`,
				accountID, now.Add(time.Minute))

			return err
		},
	)

	assertRollbackPostgresCode(
		t, conn, "an account points only at its own vault", "23503", func(tx pgx.Tx) error {
			_, err := insertAccountInTx(t, tx, uuid.Must(uuid.NewV7()), 0, now)

			return err
		},
	)

	// The deferred half of the circle: an account whose epoch row never lands
	// sails through both INSERTs and is refused at COMMIT, by the deferred
	// accounts_active_epoch_fkey. inRollback cannot see this -- a ROLLBACK
	// never triggers the deferred check -- so this probe commits.
	assertCommittedAccountWithoutEpoch(t, conn, now)

	// The reference to the active certificate is deferred as well, so that a
	// seat's new holder inserts its row before the certificate's. The probe
	// checks it at once, as a commit would.
	assertRollbackPostgresCode(
		t, conn, "an active certificate pointer must name an existing certificate", "23503", func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `
				UPDATE accounts
				SET state = 'active',
					public_key = $2,
					address = '0x9f26',
					active_certificate_hash = $3,
					updated_at = $4
				WHERE account_id = $1`,
				accountID, make([]byte, 65), hashValue('9'), now.Add(time.Minute))
			if err != nil {
				return err
			}

			_, err = tx.Exec(t.Context(), `SET CONSTRAINTS accounts_active_certificate_fkey IMMEDIATE`)

			return err
		},
	)

	assertRollbackPostgresCode(
		t, conn, "the stored manifest hash is the bare digest half", "23514", func(tx pgx.Tx) error {
			// Its own vault: the subject account is still provisioning on
			// vaultID, and accounts_one_provisioning_per_vault_key would
			// answer 23505 before the digest CHECK was ever consulted.
			free, freeErr := insertRawVaultInTx(t, tx, now)
			if freeErr != nil {
				return freeErr
			}

			_, err := tx.Exec(t.Context(), `
				INSERT INTO accounts (
					account_id, vault_id, address_format, chain_family, suite, key_epoch,
					state, manifest_canonical, account_manifest_hash, created_at, updated_at
				) VALUES ($1, $2, 'evm', 'evm', 'cb-mpc/ecdsa-mp-ac/v1', 0, 'provisioning', $3, $4, $5, $5)`,
				uuid.Must(uuid.NewV7()), free, []byte("manifest canonical"), hashValue('a'), now)

			return err
		},
	)

	assertRollbackPostgresCode(
		t, conn, "one vault holds one unfinished account", "23505", func(tx pgx.Tx) error {
			// vaultID's subject account is provisioning, so a second
			// provisioning account for it is refused by the partial unique
			// index rather than admitted.
			_, err := tx.Exec(t.Context(), `
				INSERT INTO accounts (
					account_id, vault_id, address_format, chain_family, suite, key_epoch,
					state, manifest_canonical, account_manifest_hash, created_at, updated_at
				) VALUES ($1, $2, 'evm', 'evm', 'cb-mpc/ecdsa-mp-ac/v1', 0, 'provisioning', $3, $4, $5, $5)`,
				uuid.Must(uuid.NewV7()), vaultID, []byte("manifest canonical"), bareDigest('b'), now)

			return err
		},
	)

	assertFinishedAccountFreesItsVault(t, conn, vaultID, accountID, now)
}

// The other half of accounts_one_provisioning_per_vault_key: the rule is one
// UNFINISHED account per vault, not one account. An account that reached a
// terminal state releases its vault, or the manager's "create N accounts"
// loop would stop after the first.
func assertFinishedAccountFreesItsVault(
	t *testing.T,
	conn *pgx.Conn,
	vaultID, accountID uuid.UUID,
	now time.Time,
) {
	t.Helper()

	err := inRollback(t, conn, func(tx pgx.Tx) error {
		_, updateErr := tx.Exec(t.Context(), `
			UPDATE accounts SET state = 'failed', failure_code = 'SELF_TEST_FAILED', updated_at = $2
			WHERE account_id = $1`, accountID, now.Add(time.Minute))
		if updateErr != nil {
			return updateErr
		}

		_, insertErr := tx.Exec(t.Context(), `
			INSERT INTO accounts (
				account_id, vault_id, address_format, chain_family, suite, key_epoch,
				state, manifest_canonical, account_manifest_hash, created_at, updated_at
			) VALUES ($1, $2, 'evm', 'evm', 'cb-mpc/ecdsa-mp-ac/v1', 0, 'provisioning', $3, $4, $5, $5)`,
			uuid.Must(uuid.NewV7()), vaultID, []byte("manifest canonical"), bareDigest('c'), now)

		return insertErr
	})
	require.NoError(t, err, "a finished account still held its vault")
}

func assertCommittedAccountWithoutEpoch(t *testing.T, conn *pgx.Conn, now time.Time) {
	t.Helper()

	tx, err := conn.Begin(t.Context())
	require.NoError(t, err)

	// Its own vault, for the reason the digest probe above states: vaultID
	// already carries a provisioning account, and this probe is about the
	// DEFERRED epoch foreign key rather than about the per-vault index.
	free, err := insertRawVaultInTx(t, tx, now)
	require.NoError(t, err)

	_, err = tx.Exec(t.Context(), `
		INSERT INTO accounts (
			account_id, vault_id, address_format, chain_family, suite, key_epoch,
			state, manifest_canonical, account_manifest_hash, created_at, updated_at
		) VALUES ($1, $2, 'evm', 'evm', 'cb-mpc/ecdsa-mp-ac/v1', 9, 'provisioning', $3, $4, $5, $5)`,
		uuid.Must(uuid.NewV7()), free, []byte("manifest canonical"), bareDigest('a'), now)
	require.NoError(t, err, "the deferred check must not fire at INSERT time")

	commitErr := tx.Commit(t.Context())
	require.Equal(
		t, "23503", postgresCode(t, commitErr),
		"the deferred accounts_active_epoch_fkey must refuse an account whose epoch row never landed",
	)
}

func assertEpochUniqueness(t *testing.T, conn *pgx.Conn, vaultID uuid.UUID, now time.Time) {
	t.Helper()

	accountID, err := insertAccount(t, conn, vaultID, now)
	require.NoError(t, err)

	// Epoch 0 is the account's own, created above; every probe below takes a
	// distinct epoch so a violation can only come from the rule it probes.
	// The failure-bearing states have their own probes below and cannot ride
	// here: a healthy row is the only shape this loop can insert.
	for epoch, state := range map[int64]string{
		1: "preparing",
		2: "retired",
		3: "attested",
	} {
		_, err = conn.Exec(t.Context(), `
			INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $4)`, accountID, epoch, state, now)
		require.NoError(t, err)
	}

	_, err = conn.Exec(t.Context(), `
		INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, 7, 'active', $2, $2)`, accountID, now)
	require.NoError(t, err)

	_, err = conn.Exec(t.Context(), `
		INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, 8, 'active', $2, $2)`, accountID, now)
	require.Equal(t, "23505", postgresCode(t, err), "only one epoch of an account may be active")

	assertRollbackPostgresCode(
		t, conn, "a failed epoch records its failure code", "23514", func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `
				INSERT INTO account_epochs (account_id, key_epoch, state, failure_detail, created_at, updated_at)
				VALUES ($1, 4, 'failed', 'detail without a code', $2, $2)`, accountID, now)

			return err
		},
	)

	assertRollbackPostgresCode(
		t, conn, "a healthy epoch records no failure", "23514", func(tx pgx.Tx) error {
			failureCode := "dkg_failed"
			_, err := tx.Exec(t.Context(), `
				INSERT INTO account_epochs (account_id, key_epoch, state, failure_code, created_at, updated_at)
				VALUES ($1, 5, 'attested', $2, $3, $3)`, accountID, failureCode, now)

			return err
		},
	)
}

func assertMaterialAndCertificateShape(t *testing.T, conn *pgx.Conn, accountID uuid.UUID, now time.Time) {
	t.Helper()

	_, err := conn.Exec(t.Context(), `
		INSERT INTO key_material (
			account_id, key_epoch, state, sealed_bytes, sealed_hash, public_key,
			suite, backend_version, created_at, updated_at
		) VALUES ($1, 0, 'pending', $2, $3, $4, 'cb-mpc/ecdsa-mp-ac/v1', 'cb-mpc/1', $5, $5)`,
		accountID, []byte("sealed share"), hashValue('e'), make([]byte, 65), now)
	require.NoError(t, err)

	_, err = conn.Exec(t.Context(), `
		INSERT INTO key_material (
			account_id, key_epoch, state, sealed_bytes, sealed_hash, public_key,
			suite, backend_version, created_at, updated_at
		) VALUES ($1, 0, 'active', $2, $3, $4, 'cb-mpc/ecdsa-mp-ac/v1', 'cb-mpc/1', $5, $5)`,
		accountID, []byte("sealed share"), hashValue('e'), make([]byte, 65), now)
	require.Equal(t, "23505", postgresCode(t, err), "one material row per account epoch")

	// An abandoned share is an ordinary row on an epoch of its own: the
	// account was retired before any certificate activated it, and the
	// no-recovery policy keeps the sealed bytes instead of deleting them.
	// Nothing reads the state back here -- refusing to unseal it is the
	// roster's door, not the schema's -- so the schema's whole obligation is
	// that the CHECK admits the value at all.
	_, err = conn.Exec(t.Context(), `
		INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, 1, 'preparing', $2, $2)`, accountID, now)
	require.NoError(t, err)

	_, err = conn.Exec(t.Context(), `
		INSERT INTO key_material (
			account_id, key_epoch, state, sealed_bytes, sealed_hash, public_key,
			suite, backend_version, created_at, updated_at
		) VALUES ($1, 1, 'abandoned', $2, $3, $4, 'cb-mpc/ecdsa-mp-ac/v1', 'cb-mpc/1', $5, $5)`,
		accountID, []byte("sealed share"), hashValue('e'), make([]byte, 65), now)
	require.NoError(t, err, "the CHECK admits an abandoned share")

	_, err = conn.Exec(t.Context(), `
		INSERT INTO account_certificates (
			account_id, key_epoch, certificate_bytes, certificate_hash,
			acceptance_bytes, acceptance_hash, created_at, updated_at
		) VALUES ($1, 0, $2, $3, $4, $5, $6, $6)`,
		accountID, []byte("certificate"), hashValue('f'), []byte("acceptance"), hashValue('1'), now)
	require.NoError(t, err)

	_, err = conn.Exec(t.Context(), `
		INSERT INTO account_certificates (
			account_id, key_epoch, certificate_bytes, certificate_hash,
			acceptance_bytes, acceptance_hash, created_at, updated_at
		) VALUES ($1, 0, $2, $3, $4, $5, $6, $6)`,
		accountID, []byte("different certificate"), hashValue('2'),
		[]byte("different acceptance"), hashValue('3'), now)
	require.Equal(t, "23505", postgresCode(t, err), "a certificate is append-only by account epoch")
}

type decisionProbe struct {
	decision     *string
	source       *string
	artifact     []byte
	artifactHash *string
	decidedAt    *time.Time
}

func completeDecisionProbe(decision string, now time.Time) decisionProbe {
	return decisionProbe{
		decision:     new(decision),
		source:       new("manager"),
		artifact:     []byte("exact signed decision artifact"),
		artifactHash: new(hashValue('6')),
		decidedAt:    new(now),
	}
}

func assertVaultLifecycleMatrix(t *testing.T, conn *pgx.Conn, now time.Time) {
	t.Helper()

	accepted := completeDecisionProbe("accepted", now)
	rejected := completeDecisionProbe("rejected", now)
	partialAccepted := accepted
	partialAccepted.artifactHash = nil
	emptyAccepted := accepted
	emptyAccepted.artifact = []byte{}
	wrongSource := accepted
	wrongSource.source = new("signer")

	cases := []struct {
		name     string
		state    string
		decision decisionProbe
		valid    bool
	}{
		{name: "invited", state: "invited", valid: true},
		{name: "invited rejects decision", state: "invited", decision: accepted},
		{name: "expired", state: "expired", valid: true},
		{name: "expired rejects decision", state: "expired", decision: rejected},
		{name: "accepted", state: "accepted", decision: accepted, valid: true},
		{name: "accepted requires decision bundle", state: "accepted"},
		{name: "accepted rejects opposite decision", state: "accepted", decision: rejected},
		{name: "accepted rejects partial bundle", state: "accepted", decision: partialAccepted},
		{name: "accepted rejects empty artifact", state: "accepted", decision: emptyAccepted},
		{name: "accepted rejects non-manager source", state: "accepted", decision: wrongSource},
		{name: "rejected", state: "rejected", decision: rejected, valid: true},
		{name: "rejected requires decision bundle", state: "rejected"},
		{name: "rejected rejects opposite decision", state: "rejected", decision: accepted},
	}

	for _, tc := range cases {
		t.Run("vault "+tc.name, func(t *testing.T) {
			// A vault is created as an invitation and reaches every other state
			// by an update, so the shape of a decided state is probed there.
			err := inRollback(t, conn, func(tx pgx.Tx) error {
				vaultID := uuid.Must(uuid.NewV7())
				if tc.state == "invited" {
					_, err := tx.Exec(t.Context(), `
						INSERT INTO vaults (
							vault_id, vault_hash, state, manifest_canonical, decision, decision_source,
							decision_artifact_bytes, decision_artifact_hash, received_at, expires_at,
							decided_at, created_at, updated_at
						) VALUES ($1, $2, 'invited', $3, $4, $5, $6, $7, $8, $9, $10, $8, $8)`,
						vaultID, hashValue('7'), []byte("manifest canonical"),
						tc.decision.decision, tc.decision.source, tc.decision.artifact,
						tc.decision.artifactHash, now, now.Add(time.Hour), tc.decision.decidedAt)

					return err
				}

				_, err := tx.Exec(t.Context(), `
					INSERT INTO vaults (
						vault_id, vault_hash, state, manifest_canonical, received_at, expires_at,
						created_at, updated_at
					) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
					vaultID, hashValue('7'), []byte("manifest canonical"), now, now.Add(time.Hour))
				require.NoError(t, err)

				_, err = tx.Exec(t.Context(), `
					UPDATE vaults
					SET state = $2, decision = $3, decision_source = $4, decision_artifact_bytes = $5,
					    decision_artifact_hash = $6, decided_at = $7
					WHERE vault_id = $1`,
					vaultID, tc.state, tc.decision.decision, tc.decision.source, tc.decision.artifact,
					tc.decision.artifactHash, tc.decision.decidedAt)

				return err
			})
			if tc.valid {
				require.NoError(t, err)

				return
			}
			require.Equal(t, "23514", postgresCode(t, err), "malformed vault crossed the database boundary")
		})
	}
}

type ceremonyProbe struct {
	// kind is empty for the signing attempts most of the matrix uses; the two
	// cases that are ABOUT the kind name it.
	kind         string
	startedAt    *time.Time
	endedAt      *time.Time
	response     []byte
	responseHash *string
	errorCode    *string
	errorDetail  *string
}

func assertCeremonyLifecycleMatrix(t *testing.T, conn *pgx.Conn, vaultID uuid.UUID, now time.Time) {
	t.Helper()

	accountID, err := insertAccount(t, conn, vaultID, now)
	require.NoError(t, err)

	started := new(now.Add(time.Minute))
	ended := new(now.Add(2 * time.Minute))
	response := []byte("exact ceremony response")
	responseHash := new(hashValue('9'))
	errorCode := new("ceremony_failed")
	errorDetail := new("safe detail")

	cases := []struct {
		name  string
		state string
		probe ceremonyProbe
		valid bool
	}{
		{name: "pending", state: "pending", valid: true},
		{name: "pending rejects started", state: "pending", probe: ceremonyProbe{startedAt: started}},
		{name: "pending rejects error detail", state: "pending", probe: ceremonyProbe{errorDetail: errorDetail}},
		{name: "running", state: "running", probe: ceremonyProbe{startedAt: started}, valid: true},
		{name: "running requires started", state: "running"},
		{name: "running rejects ended", state: "running", probe: ceremonyProbe{startedAt: started, endedAt: ended}},
		{
			name:  "running rejects error",
			state: "running",
			probe: ceremonyProbe{startedAt: started, errorCode: errorCode},
		},
		{
			name:  "succeeded",
			state: "succeeded",
			probe: ceremonyProbe{startedAt: started, endedAt: ended, response: response, responseHash: responseHash},
			valid: true,
		},
		{
			// A quorum member that took part in a signature without being the
			// designated result party has nothing to answer with, and this is
			// the terminal shape it reaches.
			name:  "a signing participant succeeds without a response",
			state: "succeeded",
			probe: ceremonyProbe{startedAt: started, endedAt: ended},
			valid: true,
		},
		{
			// And only a signing attempt may: a key generation that produced
			// no attestation produced nothing at all.
			name:  "a key generation still requires its response",
			state: "succeeded",
			probe: ceremonyProbe{kind: "dkg", startedAt: started, endedAt: ended},
		},
		{
			name:  "a key generation succeeds with its response",
			state: "succeeded",
			probe: ceremonyProbe{
				kind: "dkg", startedAt: started, endedAt: ended,
				response: response, responseHash: responseHash,
			},
			valid: true,
		},
		{
			name:  "succeeded rejects empty response",
			state: "succeeded",
			probe: ceremonyProbe{startedAt: started, endedAt: ended, response: []byte{}, responseHash: responseHash},
		},
		{
			name:  "succeeded rejects error",
			state: "succeeded",
			probe: ceremonyProbe{
				startedAt: started, endedAt: ended,
				response: response, responseHash: responseHash, errorCode: errorCode,
			},
		},
		{
			name:  "failed",
			state: "failed",
			probe: ceremonyProbe{startedAt: started, endedAt: ended, errorCode: errorCode, errorDetail: errorDetail},
			valid: true,
		},
		{name: "failed requires started", state: "failed", probe: ceremonyProbe{endedAt: ended, errorCode: errorCode}},
		{
			name:  "failed requires error code",
			state: "failed",
			probe: ceremonyProbe{startedAt: started, endedAt: ended, errorDetail: errorDetail},
		},
		{
			name:  "failed rejects response",
			state: "failed",
			probe: ceremonyProbe{
				startedAt: started, endedAt: ended,
				response: response, responseHash: responseHash, errorCode: errorCode,
			},
		},
		{
			name:  "native state lost",
			state: "native_state_lost",
			probe: ceremonyProbe{startedAt: started, endedAt: ended, errorCode: errorCode},
			valid: true,
		},
		{
			name:  "native state lost requires error",
			state: "native_state_lost",
			probe: ceremonyProbe{startedAt: started, endedAt: ended},
		},
		{
			name:  "native state lost requires ended",
			state: "native_state_lost",
			probe: ceremonyProbe{startedAt: started, errorCode: errorCode},
		},
		{
			name:  "native state lost rejects response",
			state: "native_state_lost",
			probe: ceremonyProbe{
				startedAt: started, endedAt: ended,
				response: response, responseHash: responseHash, errorCode: errorCode,
			},
		},
		{
			name:  "expired before start",
			state: "expired",
			probe: ceremonyProbe{endedAt: ended, errorCode: errorCode},
			valid: true,
		},
		{
			name:  "expired after start",
			state: "expired",
			probe: ceremonyProbe{startedAt: started, endedAt: ended, errorCode: errorCode, errorDetail: errorDetail},
			valid: true,
		},
		{name: "expired requires ended", state: "expired", probe: ceremonyProbe{errorCode: errorCode}},
		{name: "expired requires error", state: "expired", probe: ceremonyProbe{endedAt: ended}},
		{
			name:  "expired rejects response",
			state: "expired",
			probe: ceremonyProbe{endedAt: ended, response: response, responseHash: responseHash, errorCode: errorCode},
		},
	}

	for _, tc := range cases {
		t.Run("ceremony "+tc.name, func(t *testing.T) {
			err := inRollback(t, conn, func(tx pgx.Tx) error {
				_, err := tx.Exec(t.Context(), `
					INSERT INTO ceremony_attempts (
						attempt_id, account_id, key_epoch, kind, state, request_bytes,
						request_hash, response_bytes, response_hash, error_code, error_detail,
						expires_at, started_at, ended_at, created_at, updated_at
					) VALUES ($1, $2, 0, $14, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)`,
					uuid.Must(uuid.NewV7()), accountID, tc.state,
					[]byte("exact ceremony request"), hashValue('a'), tc.probe.response,
					tc.probe.responseHash, tc.probe.errorCode, tc.probe.errorDetail,
					now.Add(time.Hour), tc.probe.startedAt, tc.probe.endedAt, now,
					attemptKindOf(tc.probe))

				return err
			})
			if tc.valid {
				require.NoError(t, err)

				return
			}
			require.Equal(t, "23514", postgresCode(t, err), "malformed ceremony crossed the database boundary")
		})
	}

	assertOneLiveAttemptPerEpochAndKind(t, conn, accountID, now)
}

// ceremony_attempts_one_live_per_epoch_kind, in both directions.
//
// Two Hub-minted identifiers are two control keys and can occupy both strands
// at once, so the application's own refusal is not a serialization; the index
// is. It covers key generation and activation only -- two intents of one epoch
// may legitimately be signed at the same time, and a signing attempt is
// serialized by its own transaction row instead.
func assertOneLiveAttemptPerEpochAndKind(t *testing.T, conn *pgx.Conn, accountID uuid.UUID, now time.Time) {
	t.Helper()

	insert := func(tx pgx.Tx, kind, state string) error {
		_, err := tx.Exec(t.Context(), `
			INSERT INTO ceremony_attempts (
				attempt_id, account_id, key_epoch, kind, state, request_bytes,
				request_hash, expires_at, started_at, created_at, updated_at
			) VALUES ($1, $2, 0, $3, $4, $5, $6, $7, $8, $9, $9)`,
			uuid.Must(uuid.NewV7()), accountID, kind, state,
			[]byte("exact ceremony request"), hashValue('a'), now.Add(time.Hour),
			liveStartedAt(state, now), now)

		return err
	}

	for _, kind := range []string{"dkg", "activation"} {
		t.Run("ceremony one live "+kind+" per epoch", func(t *testing.T) {
			err := inRollback(t, conn, func(tx pgx.Tx) error {
				first := insert(tx, kind, "pending")
				if first != nil {
					return first
				}

				return insert(tx, kind, "running")
			})
			require.Equal(t, "23505", postgresCode(t, err),
				"a second live %s attempt for one account epoch was admitted", kind)
		})
	}

	t.Run("ceremony a signing attempt runs beside a live key generation", func(t *testing.T) {
		err := inRollback(t, conn, func(tx pgx.Tx) error {
			first := insert(tx, "dkg", "running")
			if first != nil {
				return first
			}

			return insert(tx, "signing", "pending")
		})
		require.NoError(t, err, "the lease reached signing, which serializes on its own transaction row")
	})

	t.Run("ceremony two signing attempts of one epoch run at once", func(t *testing.T) {
		err := inRollback(t, conn, func(tx pgx.Tx) error {
			first := insert(tx, "signing", "pending")
			if first != nil {
				return first
			}

			return insert(tx, "signing", "running")
		})
		require.NoError(t, err, "two intents of one epoch may legitimately be signed at once")
	})

	t.Run("ceremony a finished key generation frees its epoch", func(t *testing.T) {
		err := inRollback(t, conn, func(tx pgx.Tx) error {
			_, failed := tx.Exec(t.Context(), `
				INSERT INTO ceremony_attempts (
					attempt_id, account_id, key_epoch, kind, state, request_bytes,
					request_hash, error_code, expires_at, started_at, ended_at, created_at, updated_at
				) VALUES ($1, $2, 0, 'dkg', 'failed', $3, $4, 'ceremony_failed', $5, $6, $7, $8, $8)`,
				uuid.Must(uuid.NewV7()), accountID, []byte("exact ceremony request"), hashValue('a'),
				now.Add(time.Hour), now.Add(time.Minute), now.Add(2*time.Minute), now)
			if failed != nil {
				return failed
			}

			return insert(tx, "dkg", "pending")
		})
		require.NoError(t, err, "a terminal key generation still held its epoch")
	})
}

// liveStartedAt supplies the started_at the lifecycle CHECK requires of a
// running attempt and forbids a pending one.
func liveStartedAt(state string, now time.Time) *time.Time {
	if state != "running" {
		return nil
	}

	started := now.Add(time.Minute)

	return &started
}

// attemptKindOf defaults the matrix to signing, the kind whose lifecycle most
// of these cases are about.
func attemptKindOf(probe ceremonyProbe) string {
	if probe.kind == "" {
		return "signing"
	}

	return probe.kind
}

type transactionProbe struct {
	decision      decisionProbe
	attemptID     *uuid.UUID
	attemptKind   *string
	raw           []byte
	transactionID *string
	result        []byte
	resultHash    *string
	resultForm    *string
	failureCode   *string
	failureDetail *string
}

func assertTransactionLifecycleMatrix(t *testing.T, conn *pgx.Conn, vaultID uuid.UUID, now time.Time) {
	t.Helper()

	accountID, err := insertAccount(t, conn, vaultID, now)
	require.NoError(t, err)

	attemptID := uuid.Must(uuid.NewV7())
	_, err = conn.Exec(t.Context(), `
		INSERT INTO ceremony_attempts (
			attempt_id, account_id, key_epoch, kind, state, request_bytes, request_hash,
			response_bytes, response_hash, expires_at, started_at, ended_at, created_at, updated_at
		) VALUES ($1, $2, 0, 'signing', 'succeeded', $3, $4, $5, $6, $7, $8, $9, $8, $8)`,
		attemptID, accountID, []byte("exact signing request"), hashValue('b'),
		[]byte("exact signing response"), hashValue('d'), now.Add(time.Hour), now, now.Add(time.Minute))
	require.NoError(t, err)

	approved := completeDecisionProbe("approved", now)
	rejected := completeDecisionProbe("rejected", now)
	partialApproved := approved
	partialApproved.artifact = nil
	result := transactionProbe{
		raw:           []byte("exact raw transaction"),
		transactionID: new("0xdeadbeef"),
		result:        []byte("exact immutable result payload"),
		resultHash:    new(hashValue('f')),
		resultForm:    new("transaction"),
	}
	emptyTransactionHash := result
	emptyTransactionHash.transactionID = new("")
	resultWithoutForm := result
	resultWithoutForm.resultForm = nil
	failure := transactionProbe{failureCode: new("signing_failed"), failureDetail: new("safe detail")}
	adoptedAttempt := transactionProbe{attemptID: new(attemptID), attemptKind: new("signing")}

	cases := []struct {
		name  string
		state string
		probe transactionProbe
		valid bool
	}{
		{name: "pending decision", state: "pending_decision", valid: true},
		{name: "pending rejects decision", state: "pending_decision", probe: transactionProbe{decision: approved}},
		{
			name:  "pending rejects attempt",
			state: "pending_decision",
			probe: adoptedAttempt,
		},
		{
			name:  "pending rejects failure detail",
			state: "pending_decision",
			probe: transactionProbe{failureDetail: new("detail without code")},
		},
		{name: "approved", state: "approved", probe: transactionProbe{decision: approved}, valid: true},
		{name: "approved requires approved decision", state: "approved", probe: transactionProbe{decision: rejected}},
		{
			name:  "approved rejects attempt",
			state: "approved",
			probe: mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
		},
		{
			name:  "approved rejects partial decision",
			state: "approved",
			probe: transactionProbe{decision: partialApproved},
		},
		{
			name:  "approved rejects failure",
			state: "approved",
			probe: mergeTransactionProbe(transactionProbe{decision: approved}, failure),
		},
		{name: "rejected", state: "rejected", probe: transactionProbe{decision: rejected}, valid: true},
		{name: "rejected requires rejected decision", state: "rejected", probe: transactionProbe{decision: approved}},
		{
			name:  "rejected rejects attempt",
			state: "rejected",
			probe: mergeTransactionProbe(transactionProbe{decision: rejected}, adoptedAttempt),
		},
		{
			name:  "rejected rejects failure",
			state: "rejected",
			probe: mergeTransactionProbe(transactionProbe{decision: rejected}, failure),
		},
		{
			name:  "signing",
			state: "signing",
			probe: mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
			valid: true,
		},
		{name: "signing requires attempt", state: "signing", probe: transactionProbe{decision: approved}},
		{
			name:  "signing rejects result",
			state: "signing",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt), result,
			),
		},
		{
			name:  "participation completed",
			state: "participation_completed",
			probe: mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
			valid: true,
		},
		{
			name:  "participation requires approval",
			state: "participation_completed",
			probe: adoptedAttempt,
			valid: false,
		},
		{
			name:  "participation requires attempt",
			state: "participation_completed",
			probe: transactionProbe{decision: approved},
			valid: false,
		},
		{
			name:  "participation rejects result",
			state: "participation_completed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
				result,
			),
			valid: false,
		},
		{
			name:  "participation rejects failure",
			state: "participation_completed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
				failure,
			),
			valid: false,
		},
		{
			name:  "participation rejects result form",
			state: "participation_completed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
				transactionProbe{resultForm: new("ingredient")},
			),
			valid: false,
		},
		{
			name:  "signed",
			state: "signed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt), result,
			),
			valid: true,
		},
		{
			name:  "signed requires complete result",
			state: "signed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
				transactionProbe{raw: result.raw},
			),
		},
		{
			name:  "signed rejects empty chain transaction hash",
			state: "signed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
				emptyTransactionHash,
			),
		},
		// The form is part of the result, not a field
		// beside it. A result without one, and a form without a result, are
		// both refused -- the second on a row whose state admits no result at
		// all, which is where a form could otherwise be planted.
		{
			name:  "signed rejects a result with no form",
			state: "signed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
				resultWithoutForm,
			),
		},
		{
			name:  "pending rejects a form with no result",
			state: "pending_decision",
			probe: transactionProbe{resultForm: new("ingredient")},
		},
		{
			name:  "signed rejects failure",
			state: "signed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(
					mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt), result,
				),
				failure,
			),
		},
		{
			name:  "failed",
			state: "failed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt), failure,
			),
			valid: true,
		},
		{
			name:  "failed requires failure",
			state: "failed",
			probe: mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt),
		},
		{
			name:  "failed requires code with optional detail",
			state: "failed",
			probe: transactionProbe{
				decision:      approved,
				attemptID:     adoptedAttempt.attemptID,
				attemptKind:   adoptedAttempt.attemptKind,
				failureDetail: new("detail without code"),
			},
		},
		{
			name:  "failed rejects result",
			state: "failed",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(
					mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt), failure,
				),
				result,
			),
		},
		{name: "expired before decision", state: "expired", probe: failure, valid: true},
		{
			name:  "expired after approval",
			state: "expired",
			probe: mergeTransactionProbe(transactionProbe{decision: approved}, failure),
			valid: true,
		},
		{
			name:  "expired after attempt",
			state: "expired",
			probe: mergeTransactionProbe(
				mergeTransactionProbe(transactionProbe{decision: approved}, adoptedAttempt), failure,
			),
			valid: true,
		},
		{name: "expired requires failure", state: "expired"},
		{
			name:  "expired rejects rejected decision",
			state: "expired",
			probe: mergeTransactionProbe(transactionProbe{decision: rejected}, failure),
		},
		{
			name:  "expired rejects partial decision",
			state: "expired",
			probe: mergeTransactionProbe(transactionProbe{decision: partialApproved}, failure),
		},
		{name: "expired rejects result", state: "expired", probe: mergeTransactionProbe(failure, result)},
	}

	for _, tc := range cases {
		t.Run("transaction "+tc.name, func(t *testing.T) {
			err := inRollback(t, conn, func(tx pgx.Tx) error {
				_, err := tx.Exec(
					t.Context(),
					`
					INSERT INTO transactions (
						intent_id, account_id, key_epoch, kind, chain_gid, state,
						intent_bytes, intent_hash, view, decision, decision_source,
						decision_artifact_bytes, decision_artifact_hash, decided_at,
						signing_attempt_id, signing_attempt_kind, raw_transaction, transaction_hash,
						result_payload_bytes, result_payload_hash, result_form, failure_code, failure_detail,
						received_at, expires_at, created_at, updated_at
					) VALUES (
						$1, $2, 0, 'transfer', 'eip155:11155111', $3, $4, $5, '{}'::jsonb,
						$6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $20, $20
					)`,
					uuid.Must(uuid.NewV7()),
					accountID,
					tc.state,
					[]byte("exact transaction intent"),
					hashValue('1'),
					tc.probe.decision.decision,
					tc.probe.decision.source,
					tc.probe.decision.artifact,
					tc.probe.decision.artifactHash,
					tc.probe.decision.decidedAt,
					tc.probe.attemptID,
					tc.probe.attemptKind,
					tc.probe.raw,
					tc.probe.transactionID,
					tc.probe.result,
					tc.probe.resultHash,
					tc.probe.resultForm,
					tc.probe.failureCode,
					tc.probe.failureDetail,
					now,
					now.Add(time.Hour),
				)

				return err
			})
			if tc.valid {
				require.NoError(t, err)

				return
			}
			require.Equal(t, "23514", postgresCode(t, err), "malformed transaction crossed the database boundary")
		})
	}
}

func mergeTransactionProbe(left, right transactionProbe) transactionProbe {
	if right.decision.decision != nil {
		left.decision = right.decision
	}
	if right.attemptID != nil {
		left.attemptID = right.attemptID
	}
	if right.attemptKind != nil {
		left.attemptKind = right.attemptKind
	}
	if right.raw != nil {
		left.raw = right.raw
	}
	if right.transactionID != nil {
		left.transactionID = right.transactionID
	}
	if right.result != nil {
		left.result = right.result
	}
	if right.resultHash != nil {
		left.resultHash = right.resultHash
	}
	if right.resultForm != nil {
		left.resultForm = right.resultForm
	}
	if right.failureCode != nil {
		left.failureCode = right.failureCode
	}
	if right.failureDetail != nil {
		left.failureDetail = right.failureDetail
	}

	return left
}

// assertRelationalIdentityConstraints proves the composite identity axes: an
// attempt and a transaction are bound to the exact account epoch they name,
// and a transaction's adopted attempt is the exact ceremony attempt it
// adopted -- same account, same epoch, same kind.
func assertRelationalIdentityConstraints(t *testing.T, conn *pgx.Conn, now time.Time) {
	t.Helper()

	vaultA := uuid.Must(uuid.NewV7())
	vaultB := uuid.Must(uuid.NewV7())
	require.NoError(t, insertRawVault(t, conn, vaultA, '7', now))
	require.NoError(t, insertRawVault(t, conn, vaultB, '8', now))

	accountA, err := insertAccount(t, conn, vaultA, now)
	require.NoError(t, err)
	accountB, err := insertAccount(t, conn, vaultB, now)
	require.NoError(t, err)

	_, err = conn.Exec(t.Context(), `
		INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, 1, 'preparing', $2, $2)`, accountA, now)
	require.NoError(t, err)

	nonSigningAttemptID := uuid.Must(uuid.NewV7())
	_, err = conn.Exec(t.Context(), `
		INSERT INTO ceremony_attempts (
			attempt_id, account_id, key_epoch, kind, state, request_bytes, request_hash,
			expires_at, created_at, updated_at
		) VALUES ($1, $2, 0, 'dkg', 'pending', $3, $4, $5, $6, $6)`,
		nonSigningAttemptID, accountA, []byte("exact dkg request"), hashValue('a'),
		now.Add(time.Hour), now)
	require.NoError(t, err)

	assertRollbackPostgresCode(
		t, conn, "material rejects a foreign epoch", "23503", func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `
				INSERT INTO key_material (
					account_id, key_epoch, state, sealed_bytes, sealed_hash, public_key,
					suite, backend_version, created_at, updated_at
				) VALUES ($1, 5, 'pending', $2, $3, $4, 'cb-mpc/ecdsa-mp-ac/v1', 'cb-mpc/1', $5, $5)`,
				accountA, []byte("sealed share"), hashValue('e'), make([]byte, 65), now)

			return err
		},
	)

	assertRollbackPostgresCode(
		t, conn, "attempt rejects a foreign epoch", "23503", func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `
				INSERT INTO ceremony_attempts (
					attempt_id, account_id, key_epoch, kind, state, request_bytes, request_hash,
					expires_at, created_at, updated_at
				) VALUES ($1, $2, 5, 'signing', 'pending', $3, $4, $5, $6, $6)`,
				uuid.Must(uuid.NewV7()), accountA, []byte("mixed-axis request"),
				hashValue('b'), now.Add(time.Hour), now)

			return err
		},
	)

	assertRollbackPostgresCode(
		t, conn, "transaction rejects a foreign epoch", "23503", func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), `
				INSERT INTO transactions (
					intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes,
					intent_hash, view, received_at, expires_at, created_at, updated_at
				) VALUES ($1, $2, 5, 'transfer', 'eip155:11155111', 'pending_decision', $3, $4,
					'{}'::jsonb, $5, $6, $5, $5)`,
				uuid.Must(uuid.NewV7()), accountA, []byte("mixed-axis intent"),
				hashValue('c'), now, now.Add(time.Hour))

			return err
		},
	)

	assertAdoptedAttemptRejected(
		t, conn, "adopted attempt rejects a different epoch", accountA, 1, nonSigningAttemptID, now,
	)
	assertAdoptedAttemptRejected(
		t, conn, "adopted attempt rejects a different account", accountB, 0, nonSigningAttemptID, now,
	)
	assertAdoptedAttemptRejected(
		t, conn, "adopted attempt rejects non-signing kind", accountA, 0, nonSigningAttemptID, now,
	)

	assertRollbackPostgresCode(t, conn, "adopted attempt id requires kind", "23514", func(tx pgx.Tx) error {
		return insertAdoptedTransaction(t, tx, accountA, nonSigningAttemptID, nil, now)
	})
	assertRollbackPostgresCode(t, conn, "adopted attempt kind requires id", "23514", func(tx pgx.Tx) error {
		return insertAdoptedTransaction(t, tx, accountA, uuid.Nil, new("signing"), now)
	})

	signingAttemptID := uuid.Must(uuid.NewV7())
	_, err = conn.Exec(t.Context(), `
		INSERT INTO ceremony_attempts (
			attempt_id, account_id, key_epoch, kind, state, request_bytes, request_hash,
			expires_at, created_at, updated_at
		) VALUES ($1, $2, 0, 'signing', 'pending', $3, $4, $5, $6, $6)`,
		signingAttemptID, accountA, []byte("exact signing request"), hashValue('d'),
		now.Add(time.Hour), now)
	require.NoError(t, err)

	t.Run("adopted attempt accepts the exact signing identity", func(t *testing.T) {
		err := inRollback(t, conn, func(tx pgx.Tx) error {
			return insertAdoptedTransaction(t, tx, accountA, signingAttemptID, new("signing"), now)
		})
		require.NoError(t, err)
	})

	// One ceremony result completes at most one intent.
	err = inRollback(t, conn, func(tx pgx.Tx) error {
		insertErr := insertAdoptedTransaction(
			t,
			tx,
			accountA,
			signingAttemptID,
			new("signing"),
			now,
		)
		if insertErr != nil {
			return insertErr
		}

		return insertAdoptedTransaction(t, tx, accountA, signingAttemptID, new("signing"), now)
	})
	require.Equal(t, "23505", postgresCode(t, err), "one signing attempt completes at most one intent")
}

// vaultHashOf derives a distinct, well-shaped vault hash from a vault id, so
// a test that needs several vaults does not have to pick a fill byte no other
// row already used -- vaults_vault_hash_key refuses a repeat.
func vaultHashOf(vaultID uuid.UUID) string {
	digest := hex.EncodeToString(vaultID[:])

	return "sha256:" + digest + digest
}

// insertRawVaultInTx creates one more invited vault inside a probe's own
// transaction, for probes that need an account of their own and must not be
// answered by the per-vault index instead of the constraint they are about.
func insertRawVaultInTx(t *testing.T, tx pgx.Tx, now time.Time) (uuid.UUID, error) {
	t.Helper()

	vaultID := uuid.Must(uuid.NewV7())
	_, err := tx.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical, received_at, expires_at,
			created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		vaultID, vaultHashOf(vaultID), []byte("manifest canonical"), now, now.Add(time.Hour))

	return vaultID, err
}

// freshVault is insertRawVaultInTx's committed counterpart, for the matrices
// that mount their own account on a vault of their own.
func freshVault(t *testing.T, conn *pgx.Conn, now time.Time) uuid.UUID {
	t.Helper()

	vaultID := uuid.Must(uuid.NewV7())
	_, err := conn.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical, received_at, expires_at,
			created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		vaultID, vaultHashOf(vaultID), []byte("manifest canonical"), now, now.Add(time.Hour))
	require.NoError(t, err)

	return vaultID
}

func insertRawVault(t *testing.T, conn *pgx.Conn, vaultID uuid.UUID, hashFill byte, now time.Time) error {
	t.Helper()

	_, err := conn.Exec(t.Context(), `
		INSERT INTO vaults (
			vault_id, vault_hash, state, manifest_canonical, received_at, expires_at,
			created_at, updated_at
		) VALUES ($1, $2, 'invited', $3, $4, $5, $4, $4)`,
		vaultID, hashValue(hashFill), []byte("manifest canonical"), now, now.Add(time.Hour))

	return err
}

func assertAdoptedAttemptRejected(
	t *testing.T,
	conn *pgx.Conn,
	name string,
	accountID uuid.UUID,
	keyEpoch int64,
	attemptID uuid.UUID,
	now time.Time,
) {
	t.Helper()

	assertRollbackPostgresCode(t, conn, name, "23503", func(tx pgx.Tx) error {
		return insertAdoptedTransactionAt(t, tx, accountID, keyEpoch, attemptID, new("signing"), now)
	})
}

func insertAdoptedTransaction(
	t *testing.T,
	tx pgx.Tx,
	accountID uuid.UUID,
	attemptID uuid.UUID,
	attemptKind *string,
	now time.Time,
) error {
	t.Helper()

	return insertAdoptedTransactionAt(t, tx, accountID, 0, attemptID, attemptKind, now)
}

func insertAdoptedTransactionAt(
	t *testing.T,
	tx pgx.Tx,
	accountID uuid.UUID,
	keyEpoch int64,
	attemptID uuid.UUID,
	attemptKind *string,
	now time.Time,
) error {
	t.Helper()

	var nullableAttemptID *uuid.UUID
	if attemptID != uuid.Nil {
		nullableAttemptID = new(attemptID)
	}
	_, err := tx.Exec(t.Context(), `
		INSERT INTO transactions (
			intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes,
			intent_hash, view, decision, decision_source,
			decision_artifact_bytes, decision_artifact_hash, decided_at,
			signing_attempt_id, signing_attempt_kind, received_at, expires_at, created_at, updated_at
		) VALUES (
			$1, $2, $3, 'transfer', 'eip155:11155111', 'signing', $4, $5, '{}'::jsonb,
			'approved', 'manager', $6, $7, $8, $9, $10, $8, $11, $8, $8
		)`,
		uuid.Must(uuid.NewV7()), accountID, keyEpoch,
		[]byte("exact transaction intent"), hashValue('d'), []byte("exact approval artifact"),
		hashValue('e'), now, nullableAttemptID, attemptKind, now.Add(time.Hour))

	return err
}

//nolint:tparallel // ACL and behavior subtests deliberately share one database row and role connections.
func TestRolesKeepLeastPrivilege(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	api := connectAsRole(t, testDB, apiRole)
	signer := connectAsRole(t, testDB, signerRole)

	// The signer deletes only what it may evict or clear; the guards on vaults,
	// vault_versions and vault_invitations narrow that further to undecided
	// rows. The API deletes nothing of the product tables.
	deletes := map[string][]string{
		signerRole: {
			"vaults", "vault_versions", "vault_invitations", "vault_removal_records",
			"vault_pending_lineages",
		},
	}
	tables := slices.Concat(productTables(), vaultVersionTables())
	for _, role := range []string{apiRole, signerRole} {
		require.True(t, hasSchemaPrivilege(t, testDB.owner, role, "USAGE"))
		require.False(t, hasSchemaPrivilege(t, testDB.owner, role, "CREATE"))
		for _, table := range tables {
			require.Equal(
				t, slices.Contains(deletes[role], table), hasTablePrivilege(t, testDB.owner, role, table, "DELETE"),
				"%s DELETE on %s", role, table,
			)
			require.False(
				t, hasTablePrivilege(t, testDB.owner, role, table, "TRUNCATE"),
				"%s must not truncate %s", role, table,
			)
		}
	}

	apiSelectTables := []string{
		"account_certificates", "account_epochs", "accounts", "audit_events",
		"ceremony_attempts", "hub_pairing", "rpc_sources", "settings", "signer_identity",
		"transactions", "vaults", "vault_versions", "vault_invitations", "vault_known_participants",
		"vault_removed_participants", "vault_conflicts", "vault_removal_records",
	}
	for _, table := range apiSelectTables {
		require.True(t, hasTablePrivilege(t, testDB.owner, apiRole, table, "SELECT"), "API must read %s", table)
	}
	require.False(t, hasTablePrivilege(t, testDB.owner, apiRole, "key_material", "SELECT"))
	require.False(t, hasTablePrivilege(t, testDB.owner, apiRole, "vault_pending_lineages", "SELECT"),
		"held lineages are the worker's alone")
	require.True(t, hasTablePrivilege(t, testDB.owner, signerRole, "key_material", "SELECT"))

	_, err := api.Exec(t.Context(), "SELECT account_id, key_epoch FROM key_material")
	require.Equal(t, "42501", postgresCode(t, err), "API must be denied key material reads by Postgres")
	_, err = signer.Exec(t.Context(), "SELECT account_id, key_epoch FROM key_material")
	require.NoError(t, err)

	for _, denied := range []struct {
		conn *pgx.Conn
		role string
	}{
		{api, signerRole}, {api, "signer_dev_ddl"},
		{signer, apiRole}, {signer, "signer_dev_ddl"},
	} {
		_, roleErr := denied.conn.Exec(t.Context(), "SET ROLE "+pgx.Identifier{denied.role}.Sanitize())
		require.Equal(t, "42501", postgresCode(t, roleErr), "runtime LOGIN must not assume %s", denied.role)
	}

	assertHubPairingPrivilegeBoundary(t, testDB.owner, api, signer)
	assertSettingsPrivilegeBoundary(t, api, signer)

	for _, table := range []string{"accounts", "account_epochs", "ceremony_attempts", "key_material"} {
		query := fmt.Sprintf(
			"UPDATE %s SET updated_at = updated_at WHERE false",
			pgx.Identifier{table}.Sanitize(),
		)
		_, err = api.Exec(t.Context(), query)
		require.Equal(t, "42501", postgresCode(t, err), "API must not mutate signer-owned %s", table)

		_, err = signer.Exec(t.Context(), query)
		require.NoError(t, err, "signer must mutate signer-owned %s", table)
	}

	_, err = api.Exec(t.Context(), "UPDATE vaults SET decision = decision WHERE false")
	require.NoError(t, err, "API must mutate manager decision columns")
	_, err = api.Exec(t.Context(), "UPDATE vaults SET manifest_canonical = manifest_canonical WHERE false")
	require.Equal(t, "42501", postgresCode(t, err), "API must not rewrite immutable vault bytes")
	_, err = signer.Exec(t.Context(), "UPDATE vaults SET state = state, updated_at = updated_at WHERE false")
	require.NoError(t, err, "signer must retire an invitation whose window closed")
	_, err = signer.Exec(t.Context(), "UPDATE vaults SET decision = decision WHERE false")
	require.Equal(t, "42501", postgresCode(t, err), "signer must not write a vault decision")
	// The signer holds UPDATE on the first version's columns for one row only,
	// a joining vault whose managers decided nothing; vaults_guard refuses it
	// on every other row.
	windowed := uuid.Must(uuid.NewV7())
	insertedAt := time.Date(2026, time.September, 6, 13, 0, 0, 0, time.UTC)
	require.NoError(t, insertRawVault(t, testDB.owner, windowed, '8', insertedAt))
	_, err = signer.Exec(t.Context(),
		"UPDATE vaults SET expires_at = expires_at + interval '1 hour' WHERE vault_id = $1", windowed)
	require.Equal(t, "23514", postgresCode(t, err), "signer must not move an invited vault's window")

	assertCrossRoleTransitions(t, testDB.owner, api, signer)

	// The append-only tables admit no UPDATE for either process role.
	for _, table := range []string{"audit_events", "account_certificates"} {
		for _, conn := range []*pgx.Conn{api, signer} {
			query := fmt.Sprintf(
				"UPDATE %s SET updated_at = updated_at WHERE false",
				pgx.Identifier{table}.Sanitize(),
			)
			_, err = conn.Exec(t.Context(), query)
			require.Equal(t, "42501", postgresCode(t, err), "%s must remain append-only", table)
		}
	}
}

func assertHubPairingPrivilegeBoundary(t *testing.T, owner, api, signer *pgx.Conn) {
	t.Helper()

	t.Run("hub pairing ACL follows process ownership", func(t *testing.T) {
		require.True(t, hasTablePrivilege(t, owner, apiRole, "hub_pairing", "INSERT"))
		require.False(t, hasColumnUpdate(t, owner, apiRole, "hub_pairing", "session_generation"))
		require.True(t, hasColumnUpdate(t, owner, signerRole, "hub_pairing", "session_generation"))
	})

	now := time.Date(2026, time.September, 6, 13, 0, 0, 0, time.UTC)
	hubID := uuid.Must(uuid.NewV7())
	_, err := api.Exec(t.Context(), `
		INSERT INTO hub_pairing (
			singleton, hub_id, identity_public_key, identity_fingerprint,
			endpoint, session_generation, paired_at, created_at, updated_at
		) VALUES (true, $1, $2, $3, $4, 0, $5, $5, $5)`,
		hubID, []byte("hub identity key"), hashValue('6'), "https://hub.example", now)
	require.NoError(t, err, "API must retain initial pairing INSERT")

	t.Run("API fencing mutation is denied", func(t *testing.T) {
		_, updateErr := api.Exec(t.Context(), `
			UPDATE hub_pairing
			SET session_generation = session_generation + 1, updated_at = $2
			WHERE hub_id = $1`, hubID, now.Add(time.Minute))
		require.Equal(t, "42501", postgresCode(t, updateErr))
	})

	t.Run("signer fencing mutation is allowed", func(t *testing.T) {
		commandTag, updateErr := signer.Exec(t.Context(), `
			UPDATE hub_pairing
			SET session_generation = session_generation + 1, updated_at = $2
			WHERE hub_id = $1`, hubID, now.Add(2*time.Minute))
		require.NoError(t, updateErr)
		require.Equal(t, int64(1), commandTag.RowsAffected())

		var sessionGeneration int64
		require.NoError(t, owner.QueryRow(
			t.Context(), "SELECT session_generation FROM hub_pairing WHERE hub_id = $1", hubID,
		).Scan(&sessionGeneration))
		require.Equal(t, int64(1), sessionGeneration, "only the signer mutation may advance the fence")
	})
}

// The settings singleton's one row is split between the two processes: the
// api role owns the name half, the admission ceiling and the row's creation;
// the signer role owns the Hub's answer half. The boundary is only as real as
// the statements each role actually runs, so this exercises both roles'
// writes plus each side's forbidden one.
func assertSettingsPrivilegeBoundary(t *testing.T, api, signer *pgx.Conn) {
	t.Helper()

	now := time.Date(2026, time.September, 6, 13, 0, 0, 0, time.UTC)

	upsert := func(name string, at time.Time) error {
		_, err := api.Exec(t.Context(), `
			INSERT INTO settings (singleton, name, created_at, updated_at)
			VALUES (true, $1, $2, $2)
			ON CONFLICT (singleton) DO UPDATE SET name = EXCLUDED.name, updated_at = EXCLUDED.updated_at`,
			name, at)

		return err
	}

	require.NoError(t, upsert("signer-01", now), "the api role must create the row and rename in place")
	require.NoError(t, upsert("renamed-02", now.Add(time.Minute)))

	t.Run("the fresh row's Hub half came from the schema, not the api role", func(t *testing.T) {
		var hubName, hubNameStatus string
		var maxAccounts int
		require.NoError(t, api.QueryRow(t.Context(),
			"SELECT hub_name, hub_name_status, max_accounts FROM settings WHERE singleton").
			Scan(&hubName, &hubNameStatus, &maxAccounts))
		require.Empty(t, hubName)
		require.Equal(t, "unknown", hubNameStatus)
		require.Equal(t, 1000, maxAccounts, "the admission ceiling starts at its documented default")
	})

	t.Run("the api role cannot write the Hub half", func(t *testing.T) {
		_, err := api.Exec(t.Context(),
			"UPDATE settings SET hub_name_status = 'accepted' WHERE singleton")
		require.Equal(t, "42501", postgresCode(t, err))
	})

	t.Run("the api role moves the admission ceiling it owns", func(t *testing.T) {
		_, err := api.Exec(t.Context(),
			"UPDATE settings SET max_accounts = 5000 WHERE singleton")
		require.NoError(t, err)
	})

	t.Run("the signer role records the Hub's answer", func(t *testing.T) {
		commandTag, err := signer.Exec(t.Context(), `
			UPDATE settings
			SET hub_name = $1, hub_name_status = 'accepted', updated_at = $2
			WHERE singleton`, "renamed-02", now.Add(2*time.Minute))
		require.NoError(t, err)
		require.Equal(t, int64(1), commandTag.RowsAffected())
	})

	t.Run("the signer role cannot rename this signer nor move the ceiling", func(t *testing.T) {
		_, err := signer.Exec(t.Context(),
			"UPDATE settings SET name = 'hijacked' WHERE singleton")
		require.Equal(t, "42501", postgresCode(t, err))
		_, err = signer.Exec(t.Context(),
			"UPDATE settings SET max_accounts = 100000 WHERE singleton")
		require.Equal(t, "42501", postgresCode(t, err))
	})
}

func assertCrossRoleTransitions(t *testing.T, owner, api, signer *pgx.Conn) {
	t.Helper()

	now := time.Date(2026, time.September, 6, 13, 0, 0, 0, time.UTC)

	vaultID := uuid.Must(uuid.NewV7())
	require.NoError(t, insertRawVault(t, owner, vaultID, '7', now))
	accountID, err := insertAccount(t, owner, vaultID, now)
	require.NoError(t, err)

	transactionID := uuid.Must(uuid.NewV7())
	_, err = owner.Exec(t.Context(), `
		INSERT INTO transactions (
			intent_id, account_id, key_epoch, kind, chain_gid, state, intent_bytes,
			intent_hash, view, received_at, expires_at, created_at, updated_at
		) VALUES ($1, $2, 0, 'transfer', 'eip155:11155111', 'pending_decision', $3, $4,
			'{}'::jsonb, $5, $6, $5, $5)`,
		transactionID, accountID, []byte("exact intent"), hashValue('4'), now, now.Add(time.Hour))
	require.NoError(t, err)

	// Column grants prevent either process from writing the other process's
	// state bundle, even when the statement would touch no rows.
	_, err = api.Exec(t.Context(), "UPDATE ceremony_attempts SET started_at = started_at WHERE false")
	require.Equal(t, "42501", postgresCode(t, err), "API must not write signer attempt state")
	_, err = signer.Exec(t.Context(), "UPDATE vaults SET decision = decision WHERE false")
	require.Equal(t, "42501", postgresCode(t, err), "signer must not write manager vault decisions")
	_, err = api.Exec(t.Context(), "UPDATE transactions SET signing_attempt_id = signing_attempt_id WHERE false")
	require.Equal(t, "42501", postgresCode(t, err), "API must not write signer transaction fields")
	_, err = signer.Exec(t.Context(), "UPDATE transactions SET decision = decision WHERE false")
	require.Equal(t, "42501", postgresCode(t, err), "signer must not write manager transaction decisions")
	_, err = signer.Exec(t.Context(), "UPDATE transactions SET signing_attempt_kind = signing_attempt_kind WHERE false")
	require.NoError(t, err, "signer must write signer attempt-kind bindings")

	// Both processes legitimately own the shared lifecycle column. The finite
	// lifecycle constraint makes an isolated cross-process transition invalid
	// because the caller cannot also write the other owner's bundle.
	err = inRollback(t, api, func(tx pgx.Tx) error {
		_, updateErr := tx.Exec(t.Context(), `
			UPDATE transactions
			SET state = 'signing', updated_at = $2
			WHERE intent_id = $1`, transactionID, now.Add(time.Minute))

		return updateErr
	})
	require.Equal(t, "23514", postgresCode(t, err), "API must not perform a signer transition")
	err = inRollback(t, signer, func(tx pgx.Tx) error {
		_, updateErr := tx.Exec(t.Context(), `
			UPDATE transactions
			SET state = 'approved', updated_at = $2
			WHERE intent_id = $1`, transactionID, now.Add(time.Minute))

		return updateErr
	})
	require.Equal(t, "23514", postgresCode(t, err), "signer must not perform an API transition")
}

func newTestDatabase(t *testing.T) *testDatabase {
	t.Helper()

	// The provisioning itself lives in internal/testutil/pgtest: this package
	// is not the only one that needs a throwaway migrated database, and two
	// copies of "create, migrate, drop" is two things to keep in step.
	return wrapTestDatabase(pgtest.Clone(t))
}

// newEmptyTestDatabase is a database with the provisioning and no migration,
// which a test of the migration chain itself brings up.
func newEmptyTestDatabase(t *testing.T) *testDatabase {
	t.Helper()

	return wrapTestDatabase(pgtest.Empty(t))
}

func wrapTestDatabase(database *pgtest.Database) *testDatabase {
	return &testDatabase{clone: database, shared: nil, name: database.Name, owner: database.Owner}
}

// connectAsRole opens one connection to testDB under the development login
// that holds the capability role.
func connectAsRole(t *testing.T, testDB *testDatabase, role string) *pgx.Conn {
	t.Helper()

	login, known := map[string]pgtest.Login{apiRole: pgtest.API, signerRole: pgtest.Worker}[role]
	require.True(t, known, "no development login holds %s", role)

	if testDB.shared != nil {
		return sharedConn(t, testDB.shared, login)
	}

	return testDB.clone.Conn(t, login)
}

func assertConstraintExists(t *testing.T, conn *pgx.Conn, name string) {
	t.Helper()

	var exists bool
	err := conn.QueryRow(t.Context(), `
		SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_constraint WHERE conname = $1
		)`, name).Scan(&exists)
	require.NoError(t, err)
	require.True(t, exists, "missing constraint %s", name)
}

// columnDefault reads one column's declared default, for the tests that pin
// a default's exact value rather than merely its presence.
func columnDefault(t *testing.T, conn *pgx.Conn, table, column string) string {
	t.Helper()

	var value string
	err := conn.QueryRow(t.Context(), `
		SELECT column_default
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2`,
		table, column).Scan(&value)
	require.NoError(t, err, "reading the default of %s.%s", table, column)

	return value
}

func assertIndexExists(t *testing.T, conn *pgx.Conn, name string) {
	t.Helper()

	var exists bool
	err := conn.QueryRow(t.Context(), `
		SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_indexes
			WHERE schemaname = 'public' AND indexname = $1
		)`, name).Scan(&exists)
	require.NoError(t, err)
	require.True(t, exists, "missing index %s", name)
}

func hasSchemaPrivilege(t *testing.T, conn *pgx.Conn, role, privilege string) bool {
	t.Helper()

	var got bool
	err := conn.QueryRow(t.Context(), "SELECT has_schema_privilege($1, 'public', $2)", role, privilege).Scan(&got)
	require.NoError(t, err)

	return got
}

func hasTablePrivilege(t *testing.T, conn *pgx.Conn, role, table, privilege string) bool {
	t.Helper()

	var got bool
	err := conn.QueryRow(
		t.Context(), "SELECT has_table_privilege($1, $2, $3)", role, "public."+table, privilege,
	).Scan(&got)
	require.NoError(t, err)

	return got
}

// hasColumnUpdate answers whether one role may UPDATE one column of one
// table: hub_pairing's grants are column-scoped for both process roles, and
// settings' are column-scoped per owner.
func hasColumnUpdate(t *testing.T, conn *pgx.Conn, role, table, column string) bool {
	t.Helper()

	var got bool
	err := conn.QueryRow(
		t.Context(), "SELECT has_column_privilege($1, $2, $3, 'UPDATE')",
		role, "public."+table, column,
	).Scan(&got)
	require.NoError(t, err)

	return got
}

func hashValue(fill byte) string {
	return "sha256:" + strings.Repeat(string(fill), 64)
}

// bareDigest is the digest half alone, the form accounts.account_manifest_hash
// pins: 64 lowercase hex characters with no algorithm prefix.
func bareDigest(fill byte) string {
	return strings.Repeat(string(fill), 64)
}

func postgresCode(t *testing.T, err error) string {
	t.Helper()
	require.Error(t, err)

	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr, "expected PostgreSQL error, got %T: %v", err, err)

	return pgErr.Code
}

func assertRollbackPostgresCode(
	t *testing.T,
	conn *pgx.Conn,
	name string,
	expectedCode string,
	probe func(pgx.Tx) error,
) {
	t.Helper()

	t.Run(name, func(t *testing.T) {
		err := inRollback(t, conn, probe)
		require.Equal(t, expectedCode, postgresCode(t, err))
	})
}

func inRollback(t *testing.T, conn *pgx.Conn, probe func(pgx.Tx) error) error {
	t.Helper()

	tx, err := conn.Begin(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) })

	probeErr := probe(tx)
	require.NoError(t, tx.Rollback(t.Context()))

	return probeErr
}

func TestTronActionKindsAndRefusalException(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	now := time.Date(2026, time.October, 31, 12, 0, 0, 0, time.UTC)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, now), now)
	require.NoError(t, err)
	for _, kind := range []string{"trc20_transfer", "account_create", "stake", "delegate_resource", "undelegate_resource", "unstake", "withdraw_unstaked", "future", "", strings.Repeat("x", 65)} {
		for _, refused := range []bool{false, true} {
			err := inRollback(t, testDB.owner, func(tx pgx.Tx) error {
				state := "pending_decision"
				var failure *string
				if refused {
					state = "failed"
					failure = nullReasonIntentInvalid().Ptr()
				}
				_, execErr := tx.Exec(
					t.Context(),
					`INSERT INTO transactions (intent_id,account_id,key_epoch,kind,chain_gid,state,intent_bytes,intent_hash,view,failure_code,received_at,expires_at,created_at,updated_at) VALUES ($1,$2,0,$3,'tron:3448148188',$4,$5,$6,'{}',$7,$8,$9,$8,$8)`,
					uuid.Must(uuid.NewV7()),
					accountID,
					kind,
					state,
					[]byte("intent"),
					hashValue('a'),
					failure,
					now,
					now.Add(time.Hour),
				)

				return execErr
			})
			allowed := kind != "" && len(kind) <= 64 && (kind != "future" || refused)
			if allowed {
				require.NoError(t, err)
			} else {
				require.Equal(t, "23514", postgresCode(t, err))
			}
		}
	}
}
