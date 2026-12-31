package postgres_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	accountdomain "github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	apiencode "github.com/vilna-io/vks-signer/internal/transport/api/encode"
	transactionview "github.com/vilna-io/vks-signer/internal/view"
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
	tables = append(tables, backupTables()...)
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
		"vault_hash_only_acceptances",
		"vault_pending_lineages",
	}
}

// backupTables are the tables of the node's recovery keys, the announcements
// it verified, backup rounds with their key sets, the copies it holds and
// the pins of the holders' public shares.
func backupTables() []string {
	return []string{
		"recovery_keys",
		"recovery_keys_seen",
		"backup_accounts",
		"backup_rounds",
		"backup_round_keys",
		"backup_copies",
		"backup_pins",
	}
}

// transferTables are the tables of transfers of accounts to this node: the
// final certificates of accounts the node verified, held or not, the tries
// it admitted, its answers to requests for a seat of a try, the shares it
// restored, the cache of its own public shares, and the self-tests of tries
// with their counts.
func transferTables() []string {
	return []string{
		"account_history",
		"own_public_shares",
		"restored_shares",
		"transfer_answers",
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

// Migration 000005 replaces description columns with typed views and deletes
// rows whose old payload shape is no longer readable. Insert a real pre-view
// row under migration 000004 before applying the migration.
func TestMigrationAdmitsTheSponsoredKinds(t *testing.T) {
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
func TestMigrationRecordsARefusalUnderAnyKindAndBoundsThatKind(t *testing.T) {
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

// Migration 000007 removes viewed Bitcoin rows without required vsize, while
// preserving refused rows. Fixtures use the actual storage envelope, with
// family and vsize inside body, so the deletion predicate is exercised against
// the persisted shape rather than a flat approximation.
func TestMigrationRejectsABitcoinViewWithoutItsVsize(t *testing.T) {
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

	// And the row the DELETE spared: a refused row's envelope carries body
	// null, which extracts to SQL NULL at any depth, so the first arm passes
	// and the second is never reached.
	require.NoError(t, insertRefused(), "a refused row's body-null envelope was taken for a bitcoin view")
}

// bip122Testnet4 is the chain id of every bitcoin fixture in this file. The
// family the sweep goes on is read off the stored body, never off the chain
// id -- the distinction the refused bip122 row exists to hold.
const bip122Testnet4 = "bip122:00000000da84f2bafbbc53dee25a72ae"

// survivorRow is one row the DELETE test counts its survivors by: the chain
// the intent named, and the lifecycle state that tells the refused record
// from the viewed one.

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

// Historical flat Bitcoin bodies belong only to migration guard tests.
// Current runtime Views use the nested action shape from migration 000020.
func bitcoinViewBody(vsizeMember string) string {
	return `{"family":"bitcoin",` +
		`"inputs":[{"txid":"` + strings.Repeat("a", 64) + `","vout":0,"value":"150000",` +
		`"script":"0014751e76e8199196d454941c45d1b3a323f1433bd6"}],` +
		`"outputs":[{"address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","value":"100000"}],` +
		`"fee":"50000",` + vsizeMember + `"network":"testnet4 (` + bip122Testnet4 + `)"}`
}

// The v0.4.0 body: the same document plus the member signer/v0.8.0 requires.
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
	// role cannot write), the manager's admission ceiling, and the three vault
	// columns a build of the previous release does not name in its insert: the
	// defaults are what it means by a vault it stores, a first version with
	// this node as a member and no restore mark.
	var defaults int
	err := testDB.owner.QueryRow(t.Context(), `
		SELECT count(*)
		FROM information_schema.columns
		WHERE table_schema = 'public'
		  AND table_name = ANY($1::text[])
		  AND column_default IS NOT NULL
		  AND NOT (table_name = 'settings' AND column_name IN ('hub_name', 'hub_name_status', 'max_accounts'))
		  AND NOT (table_name = 'vaults' AND column_name IN ('final_sequence', 'membership', 'restored_from_backup'))`,
		append(productTables(), vaultVersionTables()...)).Scan(&defaults)
	require.NoError(t, err)
	require.Zero(t, defaults, "domain columns must not hide application state in defaults")

	require.Equal(t, "''::text", columnDefault(t, testDB.owner, "settings", "hub_name"))
	require.Equal(t, "'unknown'::text", columnDefault(t, testDB.owner, "settings", "hub_name_status"))
	require.Equal(t, "1000", columnDefault(t, testDB.owner, "settings", "max_accounts"))
	require.Equal(t, "0", columnDefault(t, testDB.owner, "vaults", "final_sequence"))
	require.Equal(t, "'member'::text", columnDefault(t, testDB.owner, "vaults", "membership"))
	require.Equal(t, "false", columnDefault(t, testDB.owner, "vaults", "restored_from_backup"))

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
		"vault_hash_only_acceptances_pkey",
		"vault_hash_only_acceptances_vault_fkey",
		"vault_hash_only_acceptances_bytes_check",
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
		// Migration 000006: the form is part of the result, not a field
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
			"vault_hash_only_acceptances", "vault_pending_lineages",
			"backup_rounds", "backup_round_keys", "backup_copies",
		},
	}
	tables := slices.Concat(productTables(), vaultVersionTables(), backupTables())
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
		"vault_removed_participants", "vault_conflicts", "vault_removal_records", "vault_hash_only_acceptances",
		"backup_accounts", "backup_round_keys",
	}
	for _, table := range apiSelectTables {
		require.True(t, hasTablePrivilege(t, testDB.owner, apiRole, table, "SELECT"), "API must read %s", table)
	}
	require.False(t, hasTablePrivilege(t, testDB.owner, apiRole, "key_material", "SELECT"))
	require.False(t, hasTablePrivilege(t, testDB.owner, apiRole, "vault_pending_lineages", "SELECT"),
		"held lineages are the worker's alone")
	// The API reads named columns of these and nothing of the pins.
	for _, table := range []string{"recovery_keys", "recovery_keys_seen", "backup_rounds", "backup_copies", "backup_pins"} {
		require.False(t, hasTablePrivilege(t, testDB.owner, apiRole, table, "SELECT"),
			"API must not read all of %s", table)
	}
	for _, table := range backupTables() {
		require.True(t, hasTablePrivilege(t, testDB.owner, signerRole, table, "SELECT"), "signer must read %s", table)
	}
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

// tableColumns lists one table's columns, for a test that is about a
// migration ADDING and REMOVING them rather than about any one column's
// declared shape.

// columnType and columnNullable read the two facts a JSONB NOT NULL column
// is declared by. They are separate reads because the two answers come from
// different information_schema fields, and a test that pins one and not the
// other would accept a nullable jsonb or a NOT NULL text.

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

// The supported joint release upgrades 14 -> auth15 -> auth16 -> participation17.
func TestParticipationMigrationPreservesRowsAndRepairsOnlyCurrentSuccess(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "14")
	now := time.Date(2026, time.October, 25, 10, 0, 0, 0, time.UTC)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, now), now)
	require.NoError(t, err)
	type sample struct {
		attempt, intent uuid.UUID
		state           string
		updated         time.Time
	}
	var samples []sample
	for _, shape := range []string{"success later", "success earlier", "response", "running", "failed", "expired", "native_state_lost", "old success", "signed"} {
		attemptID := uuid.Must(uuid.NewV7())
		ended := now.Add(time.Minute)
		state := "succeeded"
		var response []byte
		var responseHash, errorCode *string
		endedAt := &ended
		switch shape {
		case "response", "signed":
			response = []byte("actual result")
			responseHash = new(hashValue('a'))
		case "running":
			state = "running"
			endedAt = nil
		case "failed", "expired", "native_state_lost":
			state = shape
			errorCode = new("TERMINAL_FAILURE")
		default:
			// Resultless succeeded is the historical participation shape.
		}
		_, err = testDB.owner.Exec(
			t.Context(),
			`INSERT INTO ceremony_attempts
   (attempt_id,account_id,key_epoch,kind,state,request_bytes,request_hash,response_bytes,response_hash,error_code,expires_at,started_at,ended_at,created_at,updated_at)
   VALUES ($1,$2,0,'signing',$3,$4,$5,$6,$7,$8,$9,$10,$11,$10,$10)`,
			attemptID,
			accountID,
			state,
			[]byte("request"),
			hashValue('b'),
			response,
			responseHash,
			errorCode,
			now.Add(time.Hour),
			now,
			endedAt,
		)
		require.NoError(t, err)
		tx, beginErr := testDB.owner.Begin(t.Context())
		require.NoError(t, beginErr)
		require.NoError(t, insertAdoptedTransaction(t, tx, accountID, attemptID, new("signing"), now))
		require.NoError(t, tx.Commit(t.Context()))
		var intentID uuid.UUID
		require.NoError(
			t,
			testDB.owner.QueryRow(t.Context(), `SELECT intent_id FROM transactions WHERE signing_attempt_id=$1`, attemptID).
				Scan(&intentID),
		)
		updated := now
		if shape == "success earlier" {
			updated = now.Add(2 * time.Minute)
		}
		_, err = testDB.owner.Exec(
			t.Context(),
			`UPDATE transactions SET updated_at=$2 WHERE intent_id=$1`,
			intentID,
			updated,
		)
		require.NoError(t, err)
		if shape == "old success" {
			fresh := uuid.Must(uuid.NewV7())
			_, err = testDB.owner.Exec(t.Context(), `INSERT INTO ceremony_attempts
    (attempt_id,account_id,key_epoch,kind,state,request_bytes,request_hash,expires_at,created_at,updated_at)
    VALUES ($1,$2,0,'signing','pending',$3,$4,$5,$6,$6)`, fresh, accountID, []byte("new request"), hashValue('c'), now.Add(time.Hour), now)
			require.NoError(t, err)
			_, err = testDB.owner.Exec(
				t.Context(),
				`UPDATE transactions SET signing_attempt_id=$2 WHERE intent_id=$1`,
				intentID,
				fresh,
			)
			require.NoError(t, err)
		}
		if shape == "signed" {
			_, err = testDB.owner.Exec(
				t.Context(),
				`UPDATE transactions SET state='signed',raw_transaction=$2,transaction_hash='0xabc',result_payload_bytes=$3,result_payload_hash=$4,result_form='transaction' WHERE intent_id=$1`,
				intentID,
				[]byte("raw signed bytes"),
				[]byte("actual payload"),
				hashValue('f'),
			)
			require.NoError(t, err)

			continue
		}
		expected := "signing"
		if strings.HasPrefix(shape, "success") {
			expected = "participation_completed"
			if ended.After(updated) {
				updated = ended
			}
		}
		samples = append(samples, sample{attempt: attemptID, intent: intentID, state: expected, updated: updated})
	}
	_, err = testDB.owner.Exec(t.Context(), `INSERT INTO key_material
  (account_id,key_epoch,state,sealed_bytes,sealed_hash,public_key,suite,backend_version,created_at,updated_at)
  VALUES ($1,0,'pending',$2,$3,$4,'cb-mpc/ecdsa-mp-ac/v1','cb-mpc/1',$5,$5)`, accountID, []byte("sealed custody"), hashValue('e'), make([]byte, 65), now)
	require.NoError(t, err)
	snapshot := func() string {
		t.Helper()
		var value string
		require.NoError(t, testDB.owner.QueryRow(t.Context(), `SELECT jsonb_build_object(
   'custody',(SELECT jsonb_agg(to_jsonb(k)) FROM key_material k),
   'signed',(SELECT jsonb_agg(to_jsonb(t)) FROM transactions t WHERE state='signed'),
   'accounts',(SELECT jsonb_agg(to_jsonb(a)) FROM accounts a),
   'epochs',(SELECT jsonb_agg(to_jsonb(e)) FROM account_epochs e))::text`).Scan(&value))

		return value
	}
	preservedBefore := snapshot()
	var attemptsBefore string
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT jsonb_agg(to_jsonb(a) ORDER BY attempt_id)::text FROM ceremony_attempts a`).
			Scan(&attemptsBefore),
	)
	for _, version := range []string{"15", "16", "17"} {
		testDB.clone.Migrate(t, "goto", version)
	}
	assertSamples := func(completed string) {
		t.Helper()
		require.Equal(t, preservedBefore, snapshot())
		for _, row := range samples {
			var state string
			var updated time.Time
			var noResult bool
			require.NoError(t, testDB.owner.QueryRow(t.Context(), `SELECT state,updated_at,
    raw_transaction IS NULL AND transaction_hash IS NULL AND result_payload_bytes IS NULL AND result_payload_hash IS NULL AND result_form IS NULL AND failure_code IS NULL AND failure_detail IS NULL
    FROM transactions WHERE intent_id=$1`, row.intent).Scan(&state, &updated, &noResult))
			expected := row.state
			if expected == "participation_completed" {
				expected = completed
			}
			require.Equal(t, expected, state)
			require.Equal(t, row.updated, updated.UTC())
			require.True(t, noResult)
		}
		var attemptsAfter string
		require.NoError(
			t,
			testDB.owner.QueryRow(t.Context(), `SELECT jsonb_agg(to_jsonb(a) ORDER BY attempt_id)::text FROM ceremony_attempts a`).
				Scan(&attemptsAfter),
		)
		require.Equal(t, attemptsBefore, attemptsAfter)
	}
	assertSamples("participation_completed")
	var audits int
	require.NoError(t, testDB.owner.QueryRow(t.Context(), `SELECT count(*) FROM audit_events`).Scan(&audits))
	require.Zero(t, audits)
	require.True(t, hasTablePrivilege(t, testDB.owner, signerRole, "transactions", "SELECT"))
	require.True(t, hasTablePrivilege(t, testDB.owner, apiRole, "transactions", "SELECT"))
	testDB.clone.Migrate(t, "down", "1")
	assertSamples("signing")
	testDB.clone.Migrate(t, "goto", "17")
	assertSamples("participation_completed")
}

const oldTronBody = `{"family":"tron","to":"TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe","amount":"25000000","fee_limit":"0","expiration_unix_ms":1700000060000,"network":"Nile (tron:3448148188)"}`

func tronMigrationFixture(t *testing.T) (*testDatabase, uuid.UUID, time.Time) {
	t.Helper()
	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "17")
	now := time.Date(2026, time.October, 31, 12, 0, 0, 0, time.UTC)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, now), now)
	require.NoError(t, err)

	return testDB, accountID, now
}

func insertTronHistory(
	t *testing.T,
	testDB *testDatabase,
	accountID uuid.UUID,
	now time.Time,
	chainGID, body string,
) uuid.UUID {
	t.Helper()
	row := storedRow(accountID, chainGID, viewedView(body), now)
	inserted, err := postgres.NewTransactionRepo(postgres.NewHandle(testDB.owner)).Insert(t.Context(), row)
	require.NoError(t, err)
	require.True(t, inserted)

	return row.IntentID.UUID()
}

func tronHistorySnapshot(t *testing.T, testDB *testDatabase, expression string) string {
	t.Helper()
	var result string
	require.NoError(t, testDB.owner.QueryRow(t.Context(), `SELECT jsonb_build_object(
 'transactions',(SELECT jsonb_agg(`+expression+` ORDER BY intent_id) FROM transactions t),
 'attempts',(SELECT jsonb_agg(to_jsonb(a) ORDER BY attempt_id) FROM ceremony_attempts a),
 'audit',(SELECT jsonb_agg(to_jsonb(a)) FROM audit_events a),
 'custody',(SELECT jsonb_agg(to_jsonb(k) ORDER BY account_id,key_epoch) FROM key_material k),
 'accounts',(SELECT jsonb_agg(to_jsonb(a)) FROM accounts a),
 'epochs',(SELECT jsonb_agg(to_jsonb(a)) FROM account_epochs a))::text`).Scan(&result))
	// Return only a digest so assertions cannot print persisted approval bodies.

	return fmt.Sprintf("%x", sha256.Sum256([]byte(result)))
}

func applyTronMigrationSQL(t *testing.T, testDB *testDatabase, direction string) error {
	t.Helper()
	raw, err := os.ReadFile(
		"../../../database/postgres/migrations/000018_backfill_tron_action_views." + direction + ".sql",
	)
	require.NoError(t, err)
	tx, err := testDB.owner.Begin(t.Context())
	require.NoError(t, err)
	defer func() { require.NoError(t, tx.Rollback(context.WithoutCancel(t.Context()))) }()
	_, err = tx.Exec(t.Context(), string(raw))
	if err != nil {
		return err
	}

	return nil // rejection tests always roll back, even if the migration wrongly accepts.
}

func TestTronActionViewMigrationPreservesHistory(t *testing.T) {
	t.Parallel()
	testDB, accountID, now := tronMigrationFixture(t)
	idsToRead := []uuid.UUID{}
	for _, state := range []string{"pending_decision", "approved", "rejected", "signed", "expired", "participation_completed"} {
		id := insertTronHistory(t, testDB, accountID, now, "tron:3448148188", oldTronBody)
		idsToRead = append(idsToRead, id)
		if state == "pending_decision" {
			continue
		}
		if state == "expired" {
			_, err := testDB.owner.Exec(
				t.Context(),
				`UPDATE transactions SET state='expired',failure_code='EXPIRED' WHERE intent_id=$1`,
				id,
			)
			require.NoError(t, err)

			continue
		}
		decision := "approved"
		if state == "rejected" {
			decision = "rejected"
		}
		_, err := testDB.owner.Exec(
			t.Context(),
			`UPDATE transactions SET state=$2,decision=$2,decision_source='manager',decision_artifact_bytes=$3,decision_artifact_hash=$4,decided_at=received_at WHERE intent_id=$1`,
			id,
			decision,
			[]byte("decision"),
			hashValue('a'),
		)
		require.NoError(t, err)
		if state == "approved" || state == "rejected" {
			continue
		}
		attemptID := uuid.Must(uuid.NewV7())
		_, err = testDB.owner.Exec(
			t.Context(),
			`INSERT INTO ceremony_attempts (attempt_id,account_id,key_epoch,kind,state,request_bytes,request_hash,expires_at,created_at,updated_at) VALUES ($1,$2,0,'signing','pending',$3,$4,$5,$6,$6)`,
			attemptID,
			accountID,
			[]byte("request"),
			hashValue('b'),
			now.Add(time.Hour),
			now,
		)
		require.NoError(t, err)
		_, err = testDB.owner.Exec(
			t.Context(),
			`UPDATE transactions SET state='signing',signing_attempt_id=$2,signing_attempt_kind='signing' WHERE intent_id=$1`,
			id,
			attemptID,
		)
		require.NoError(t, err)
		if state == "signed" {
			_, err = testDB.owner.Exec(
				t.Context(),
				`UPDATE transactions SET state='signed',raw_transaction=$2,transaction_hash='exact result',result_payload_bytes=$3,result_payload_hash=$4,result_form='transaction' WHERE intent_id=$1`,
				id,
				[]byte("signed bytes"),
				[]byte("result bytes"),
				hashValue('c'),
			)
		} else {
			_, err = testDB.owner.Exec(
				t.Context(),
				`UPDATE transactions SET state='participation_completed' WHERE intent_id=$1`,
				id,
			)
		}
		require.NoError(t, err)
	}
	zeroID := insertTronHistory(
		t,
		testDB,
		accountID,
		now,
		"tron:3448148188",
		strings.ReplaceAll(
			strings.ReplaceAll(oldTronBody, `"amount":"25000000"`, `"amount":"0"`),
			`1700000060000`,
			`0`,
		),
	)
	evm := insertTronHistory(t, testDB, accountID, now, "eip155:1", `{"family":"evm"}`)
	btc := insertTronHistory(t, testDB, accountID, now, bip122Testnet4, bitcoinViewBodyWithVsize())
	refused := storedRow(accountID, "tron:3448148188", transactiondomain.StoredView{}, now)
	refused.State = transactiondomain.StateFailed
	refused.FailureCode = nullReasonIntentInvalid()
	repo := postgres.NewTransactionRepo(postgres.NewHandle(testDB.owner))
	foreignRefused := storedRow(accountID, "eip155:1", transactiondomain.StoredView{}, now)
	foreignRefused.State = transactiondomain.StateFailed
	foreignRefused.FailureCode = nullReasonIntentInvalid()
	foreignRefused.Kind = protocol.IntentKind("stake")
	_, err := repo.Insert(t.Context(), foreignRefused)
	require.NoError(t, err)
	_, err = repo.Insert(t.Context(), refused)
	require.NoError(t, err)
	var unrelatedBefore string
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT jsonb_agg(to_jsonb(t) ORDER BY intent_id)::text FROM transactions t WHERE intent_id IN ($1::uuid,$2::uuid,$3::uuid,$4::uuid)`, evm, btc, refused.IntentID.UUID(), foreignRefused.IntentID.UUID()).
			Scan(&unrelatedBefore),
	)
	before := tronHistorySnapshot(t, testDB, "to_jsonb(t) #- '{view,body}'")
	testDB.clone.Migrate(t, "goto", "18")
	require.Equal(t, before, tronHistorySnapshot(t, testDB, "to_jsonb(t) #- '{view,body}'"))
	var unrelatedAfter string
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT jsonb_agg(to_jsonb(t) ORDER BY intent_id)::text FROM transactions t WHERE intent_id IN ($1::uuid,$2::uuid,$3::uuid,$4::uuid)`, evm, btc, refused.IntentID.UUID(), foreignRefused.IntentID.UUID()).
			Scan(&unrelatedAfter),
	)
	require.Equal(t, unrelatedBefore, unrelatedAfter)
	const projectionQuery = `SELECT view #>> '{body,action,amount}',
		view #>> '{body,action,fee_limit}', (view #>> '{body,expiration_unix_ms}')::bigint
		FROM transactions WHERE intent_id=$1`
	for _, id := range idsToRead {
		var amount, fee string
		var expiration int64
		require.NoError(t, testDB.owner.QueryRow(t.Context(), projectionQuery, id).Scan(&amount, &fee, &expiration))
		require.Equal(t, "25000000", amount)
		require.Equal(t, "0", fee)
		require.Equal(t, int64(1700000060000), expiration)
	}
	var zeroAmount, zeroFee string
	var zeroExpiration int64
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), projectionQuery, zeroID).Scan(&zeroAmount, &zeroFee, &zeroExpiration),
	)
	require.Equal(t, "0", zeroAmount)
	require.Equal(t, "0", zeroFee)
	require.Equal(t, int64(0), zeroExpiration)
	loaded, _, err := repo.GetByIntentID(t.Context(), refused.IntentID)
	require.NoError(t, err)
	encoded, err := apiencode.ToTransaction(transactionview.ToTransactionView(loaded))
	require.NoError(t, err)
	require.True(t, encoded.View.IsNull())
	require.True(t, encoded.ResultForm.IsNull())
	require.Empty(t, encoded.Digests)
}

func TestTronActionViewMigrationRejectsUnexpectedBodies(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"missing body":          `view - 'body'`,
		"null wrapper":          `'null'::jsonb`,
		"scalar wrapper":        `'1'::jsonb`,
		"wrong body family":     `jsonb_set(view,'{body,family}','"evm"')`,
		"missing amount":        `view #- '{body,amount}'`,
		"numeric amount":        `jsonb_set(view,'{body,amount}','1')`,
		"null amount":           `jsonb_set(view,'{body,amount}','null')`,
		"negative amount":       `jsonb_set(view,'{body,amount}','"-1"')`,
		"nondecimal amount":     `jsonb_set(view,'{body,amount}','"1.1"')`,
		"negative fee":          `jsonb_set(view,'{body,fee_limit}','"-1"')`,
		"nondecimal fee":        `jsonb_set(view,'{body,fee_limit}','"abc"')`,
		"numeric fee":           `jsonb_set(view,'{body,fee_limit}','1')`,
		"empty recipient":       `jsonb_set(view,'{body,to}','""')`,
		"numeric recipient":     `jsonb_set(view,'{body,to}','1')`,
		"empty network":         `jsonb_set(view,'{body,network}','""')`,
		"numeric network":       `jsonb_set(view,'{body,network}','1')`,
		"null expiration":       `jsonb_set(view,'{body,expiration_unix_ms}','null')`,
		"string expiration":     `jsonb_set(view,'{body,expiration_unix_ms}','"1"')`,
		"fractional expiration": `jsonb_set(view,'{body,expiration_unix_ms}','1.1')`,
		"negative expiration":   `jsonb_set(view,'{body,expiration_unix_ms}','-1')`,
		"overflow expiration":   `jsonb_set(view,'{body,expiration_unix_ms}','9007199254740992')`,
		"extra key":             `jsonb_set(view,'{body,extra}','1')`,
		"foreign Tron wrapper":  `jsonb_set(jsonb_set(view,'{kind}','"stake"'),'{body,family}','"evm"')`,
		"wrong wrapper kind":    `jsonb_set(view,'{kind}','"stake"')`,
		"missing wrapper form":  `view - 'form'`,
		"wrong wrapper form":    `jsonb_set(view,'{form}','"ingredient"')`,
		"array body":            `jsonb_set(view,'{body}','[]')`,
		"scalar body":           `jsonb_set(view,'{body}','1')`,
		"null nonrefused body":  `jsonb_set(view,'{body}','null')`,
		"already nested":        `jsonb_set(view,'{body}',((view->'body') - 'to' - 'amount' - 'fee_limit') || '{"action":{"kind":"transfer","to":"T","amount":"1","fee_limit":"0"}}')`,
		"malformed wrapper":     `'{"body":{"family":"tron"}}'::jsonb`,
		"wrong row kind":        "view",
		"contradictory chain":   "view",
	}
	for name, expression := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testDB, accountID, now := tronMigrationFixture(t)
			insertTronHistory(t, testDB, accountID, now, "tron:3448148188", oldTronBody)
			id := insertTronHistory(t, testDB, accountID, now, "tron:3448148188", oldTronBody)
			_, err := testDB.owner.Exec(
				t.Context(),
				`UPDATE transactions SET view=`+expression+` WHERE intent_id=$1`,
				id,
			)
			require.NoError(t, err)
			if name == "wrong row kind" {
				_, err = testDB.owner.Exec(
					t.Context(),
					`UPDATE transactions SET kind='erc20_transfer' WHERE intent_id=$1`,
					id,
				)
			}
			if name == "contradictory chain" || name == "foreign Tron wrapper" {
				_, err = testDB.owner.Exec(
					t.Context(),
					`UPDATE transactions SET chain_gid='eip155:1' WHERE intent_id=$1`,
					id,
				)
			}
			require.NoError(t, err)
			before := tronHistorySnapshot(t, testDB, "to_jsonb(t)")
			require.Error(t, applyTronMigrationSQL(t, testDB, "up"))
			// Never print saved bodies in diagnostics, including on assertion failure.
			require.Equal(
				t,
				before,
				tronHistorySnapshot(t, testDB, "to_jsonb(t)"),
				"migration failure changed persisted history",
			)
		})
	}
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

func TestTronActionViewMigrationDownIsLosslessOrRefuses(t *testing.T) {
	t.Parallel()
	testDB, accountID, now := tronMigrationFixture(t)
	id := insertTronHistory(t, testDB, accountID, now, "tron:3448148188", oldTronBody)
	before := tronHistorySnapshot(t, testDB, "to_jsonb(t)")
	testDB.clone.Migrate(t, "goto", "18")
	testDB.clone.Migrate(t, "down", "1")
	require.Equal(t, before, tronHistorySnapshot(t, testDB, "to_jsonb(t)"), "native downgrade changed history")
	testDB.clone.Migrate(t, "goto", "18")
	_, err := testDB.owner.Exec(
		t.Context(),
		`UPDATE transactions SET kind='withdraw_unstaked',view=jsonb_set(jsonb_set(view,'{kind}','"withdraw_unstaked"'),'{body,action}','{"kind":"withdraw_unstaked"}') WHERE intent_id=$1`,
		id,
	)
	require.NoError(t, err)
	before = tronHistorySnapshot(t, testDB, "to_jsonb(t)")
	require.Error(t, applyTronMigrationSQL(t, testDB, "down"))
	require.Equal(t, before, tronHistorySnapshot(t, testDB, "to_jsonb(t)"), "refused downgrade changed history")
}

const oldSponsorBody = `{"family":"evm","action":{"kind":"sponsor_envelope","chain_id":"1","payment":{"mode":"self","nonce":"0","gas_limit":"100000","max_fee_per_gas":"2","max_priority_fee_per_gas":"1"},"event":{"to":"0x52908400098527886e0f7030069857d2e4169ee7","authorization":null,"inner":{"kind":"transfer","chain_id":"1","payment":{"mode":"sponsored","sponsor":"0x3333333333333333333333333333333333333333","delegate_nonce":"0","authorization":null},"event":{"to":"0x2222222222222222222222222222222222222222","value":"1"},"built":null}},"built":{"type":2,"to":"0x52908400098527886E0F7030069857D2E4169EE7","value":"0","calldata":"0x","nonce":"0","gas_limit":"100000","max_fee_per_gas":"2","max_priority_fee_per_gas":"1","authorization_list":[]}}}`

func sponsorMigrationFixture(t *testing.T) (*testDatabase, uuid.UUID, time.Time) {
	t.Helper()
	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "18")
	now := time.Date(2026, time.November, 14, 12, 0, 0, 0, time.UTC)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, now), now)
	require.NoError(t, err)

	return testDB, accountID, now
}

func insertSponsorHistory(t *testing.T, db *testDatabase, account uuid.UUID, now time.Time) uuid.UUID {
	t.Helper()
	row := storedRow(account, "eip155:1", viewedView(oldSponsorBody), now)
	row.Kind = protocol.IntentKind("sponsor_envelope")
	row.View.Kind = row.Kind
	inserted, err := postgres.NewTransactionRepo(postgres.NewHandle(db.owner)).Insert(t.Context(), row)
	require.NoError(t, err)
	require.True(t, inserted)

	return row.IntentID.UUID()
}

func applySponsorMigrationSQL(t *testing.T, testDB *testDatabase, direction string) error {
	t.Helper()
	raw, err := os.ReadFile(
		"../../../database/postgres/migrations/000019_remove_sponsor_business_view." + direction + ".sql",
	)
	require.NoError(t, err)
	tx, err := testDB.owner.Begin(t.Context())
	require.NoError(t, err)
	defer func() { require.NoError(t, tx.Rollback(context.WithoutCancel(t.Context()))) }()
	_, err = tx.Exec(t.Context(), string(raw))

	return err
}

func TestSponsorProjectionMigrationPreservesHistory(t *testing.T) {
	t.Parallel()
	testDB, account, now := sponsorMigrationFixture(t)
	id := insertSponsorHistory(t, testDB, account, now)
	pub, priv, err := identity.Generate(rand.Reader)
	require.NoError(t, err)
	approval, err := artifacts.NewTransactionApproval(priv, uuid.Must(uuid.NewV7()), account, id,
		hashValue('8'), hashValue('a'), 0, artifacts.DecisionAccepted, now.UnixMilli())
	require.NoError(t, err)
	require.NoError(t, approval.Validate())
	approvalBytes := artifact.Signed{
		Canonical:         approval.Canonical(),
		IdentitySignature: approval.IdentitySignature,
	}.Encode()
	_, err = testDB.owner.Exec(t.Context(), `UPDATE transactions SET state='approved',decision='approved',
 decision_source='manager',decision_artifact_bytes=$2,decision_artifact_hash=$3,decided_at=received_at WHERE intent_id=$1`,
		id, approvalBytes, artifact.Hash(approvalBytes))
	require.NoError(t, err)
	signedID := insertSponsorHistory(t, testDB, account, now)
	signedApproval, err := artifacts.NewTransactionApproval(priv, approval.SignerID, account, signedID,
		hashValue('8'), hashValue('a'), 0, artifacts.DecisionAccepted, now.UnixMilli())
	require.NoError(t, err)
	signedApprovalBytes := artifact.Signed{
		Canonical:         signedApproval.Canonical(),
		IdentitySignature: signedApproval.IdentitySignature,
	}.Encode()
	attemptID := uuid.Must(uuid.NewV7())
	_, err = testDB.owner.Exec(t.Context(), `INSERT INTO ceremony_attempts
 (attempt_id,account_id,key_epoch,kind,state,request_bytes,request_hash,expires_at,created_at,updated_at)
 VALUES ($1,$2,0,'signing','pending',$3,$4,$5,$6,$6)`,
		attemptID, account, []byte("exact ceremony request"), hashValue('b'), now.Add(time.Hour), now)
	require.NoError(t, err)
	_, err = testDB.owner.Exec(t.Context(), `UPDATE transactions SET state='approved',decision='approved',
 decision_source='manager',decision_artifact_bytes=$2,decision_artifact_hash=$3,decided_at=received_at WHERE intent_id=$1`,
		signedID, signedApprovalBytes, artifact.Hash(signedApprovalBytes))
	require.NoError(t, err)
	_, err = testDB.owner.Exec(
		t.Context(),
		`UPDATE transactions SET state='signing',signing_attempt_id=$2,signing_attempt_kind='signing' WHERE intent_id=$1`,
		signedID,
		attemptID,
	)
	require.NoError(t, err)
	_, err = testDB.owner.Exec(
		t.Context(),
		`UPDATE transactions SET state='signed',raw_transaction=$2,transaction_hash='exact transaction hash',
 result_payload_bytes=$3,result_payload_hash=$4,result_form='transaction' WHERE intent_id=$1`,
		signedID,
		[]byte("exact signed transaction"),
		[]byte("exact result payload"),
		hashValue('c'),
	)
	require.NoError(t, err)
	_, err = testDB.owner.Exec(
		t.Context(),
		`UPDATE ceremony_attempts SET state='succeeded',started_at=created_at,ended_at=created_at,
 response_bytes=$2,response_hash=$3 WHERE attempt_id=$1`,
		attemptID,
		[]byte("exact ceremony response"),
		hashValue('d'),
	)
	require.NoError(t, err)
	_, err = testDB.owner.Exec(t.Context(), `INSERT INTO key_material
 (account_id,key_epoch,state,sealed_bytes,sealed_hash,public_key,suite,backend_version,created_at,updated_at)
 VALUES ($1,0,'pending',$2,$3,$4,'cb-mpc/ecdsa-mp-ac/v1','cb-mpc/1',$5,$5)`,
		account, []byte("exact sealed custody"), hashValue('e'), make([]byte, 65), now)
	require.NoError(t, err)
	authorization := `{"chain_id":"1","delegate":"0x0000000000000000000000000000000000000000","nonce":"0","y_parity":0,"r":"0x` + strings.Repeat(
		"1",
		64,
	) + `","s":"0x` + strings.Repeat(
		"2",
		64,
	) + `"}`
	for kind, event := range map[string]string{
		"transfer":           `{"to":"0x2222222222222222222222222222222222222222","value":"1"}`,
		"erc20_transfer":     `{"token":"0x1111111111111111111111111111111111111111","to":"0x2222222222222222222222222222222222222222","amount":"1"}`,
		"erc20_approve":      `{"token":"0x1111111111111111111111111111111111111111","spender":"0x2222222222222222222222222222222222222222","amount":"1"}`,
		"delegation":         `{"account_nonce":"0"}`,
		"sponsor_delegation": `{"to":"0x1111111111111111111111111111111111111111","authorization":` + authorization + `}`,
	} {
		var body string
		require.NoError(t, testDB.owner.QueryRow(t.Context(), `SELECT jsonb_build_object('family','evm','action',
 (($1::jsonb->'action') - 'event') || jsonb_build_object('kind',$2::text,'event',$3::jsonb)
 || CASE WHEN $2='delegation' THEN '{"payment":null,"built":null}'::jsonb ELSE '{}'::jsonb END)::text`,
			oldSponsorBody, kind, event).Scan(&body))
		row := storedRow(account, "eip155:1", viewedView(body), now)
		row.Kind = protocol.IntentKind(kind)
		row.View.Kind = row.Kind
		if kind == "delegation" {
			row.View.Form = chain.FormIngredient
		}
		_, err := postgres.NewTransactionRepo(postgres.NewHandle(testDB.owner)).Insert(t.Context(), row)
		require.NoError(t, err)
	}
	insertTronHistory(
		t,
		testDB,
		account,
		now,
		"tron:3448148188",
		`{"family":"tron","network":"Nile (tron:3448148188)","expiration_unix_ms":1700000060000,"action":{"kind":"transfer","to":"TYNYPqVYqj7Fv8CqV3AJZ4mmhNuAx7CxHe","amount":"25000000","fee_limit":"0"}}`,
	)
	insertTronHistory(t, testDB, account, now, bip122Testnet4, bitcoinViewBodyWithVsize())
	refused := storedRow(account, "eip155:1", transactiondomain.StoredView{}, now)
	refused.State = transactiondomain.StateFailed
	refused.FailureCode = nullReasonIntentInvalid()
	_, err = postgres.NewTransactionRepo(postgres.NewHandle(testDB.owner)).Insert(t.Context(), refused)
	require.NoError(t, err)
	// Compare the complete history, excluding precisely the removed member.
	before := tronHistorySnapshot(t, testDB, "to_jsonb(t) #- '{view,body,action,event,inner}'")
	testDB.clone.Migrate(t, "goto", "19")
	require.Equal(t, before, tronHistorySnapshot(t, testDB, "to_jsonb(t) #- '{view,body,action,event,inner}'"))
	var hasInner bool
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT view->'body'->'action'->'event' ? 'inner' FROM transactions WHERE intent_id=$1`, id).
			Scan(&hasInner),
	)
	require.False(t, hasInner)
	loaded, _, err := postgres.NewTransactionRepo(postgres.NewHandle(testDB.owner)).
		GetByIntentID(t.Context(), ids.IntentID(id))
	require.NoError(t, err)
	_, err = apiencode.ToTransaction(transactionview.ToTransactionView(loaded))
	require.NoError(t, err)
	var storedApproval []byte
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT decision_artifact_bytes FROM transactions WHERE intent_id=$1`, id).
			Scan(&storedApproval),
	)
	decodedApproval, err := artifact.Decode(storedApproval)
	require.NoError(t, err)
	require.Equal(t, approval.Canonical(), decodedApproval.Canonical)
	require.NoError(
		t,
		identity.Verify(
			pub,
			canonical.DomainTransactionApproval,
			decodedApproval.Canonical,
			decodedApproval.IdentitySignature,
		),
	)
	var savedIntentHash, savedManifestHash string
	var savedEpoch uint64
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT t.intent_hash,'sha256:'||a.account_manifest_hash,t.key_epoch
 FROM transactions t JOIN accounts a USING (account_id) WHERE t.intent_id=$1`, id).Scan(&savedIntentHash, &savedManifestHash, &savedEpoch),
	)
	require.Equal(t, approval.IntentHash, savedIntentHash)
	require.Equal(t, approval.AccountManifestHash, savedManifestHash)
	require.Equal(t, approval.KeyEpoch, savedEpoch)
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT decision_artifact_bytes FROM transactions WHERE intent_id=$1`, signedID).
			Scan(&storedApproval),
	)
	decodedApproval, err = artifact.Decode(storedApproval)
	require.NoError(t, err)
	require.Equal(t, signedApproval.Canonical(), decodedApproval.Canonical)
	require.NoError(
		t,
		identity.Verify(
			pub,
			canonical.DomainTransactionApproval,
			decodedApproval.Canonical,
			decodedApproval.IdentitySignature,
		),
	)
	before = tronHistorySnapshot(t, testDB, "to_jsonb(t)")
	require.Error(t, applySponsorMigrationSQL(t, testDB, "down"))
	require.Equal(t, before, tronHistorySnapshot(t, testDB, "to_jsonb(t)"))
}

func TestSponsorProjectionMigrationRefusesAtomically(t *testing.T) {
	t.Parallel()
	for name, mutation := range map[string]string{
		"missing body":            `view=view-'body'`,
		"null body":               `view=jsonb_set(view,'{body}','null')`,
		"wrong family":            `view=jsonb_set(view,'{body,family}','"tron"')`,
		"wrong row kind":          `kind='transfer'`,
		"wrong wrapper":           `view=jsonb_set(view,'{kind}','"transfer"')`,
		"wrong action":            `view=jsonb_set(view,'{body,action,kind}','"transfer"')`,
		"wrong chain":             `chain_gid='tron:3448148188'`,
		"wrong numeric chain":     `view=jsonb_set(view,'{body,action,chain_id}','"2"')`,
		"missing inner":           `view=view #- '{body,action,event,inner}'`,
		"null inner":              `view=jsonb_set(view,'{body,action,event,inner}','null')`,
		"malformed event":         `view=jsonb_set(view,'{body,action,event}','[]')`,
		"malformed inner":         `view=jsonb_set(view,'{body,action,event,inner}','{}')`,
		"wrong payment":           `view=jsonb_set(view,'{body,action,payment,mode}','"sponsored"')`,
		"wrong form":              `view=jsonb_set(view,'{form}','"ingredient"')`,
		"invalid digest encoding": `view=jsonb_set(view,'{digests}','["!"]')`,
		"invalid digest type":     `view=jsonb_set(view,'{digests}','[1]')`,
		"missing digest":          `view=jsonb_set(view,'{digests}','[]')`,
		"wrong digest length":     `view=jsonb_set(view,'{digests}','["AA=="]')`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testDB, account, now := sponsorMigrationFixture(t)
			insertSponsorHistory(t, testDB, account, now)
			id := insertSponsorHistory(t, testDB, account, now)
			_, err := testDB.owner.Exec(t.Context(), `UPDATE transactions SET `+mutation+` WHERE intent_id=$1`, id)
			require.NoError(t, err)
			before := tronHistorySnapshot(t, testDB, "to_jsonb(t)")
			require.Error(t, applySponsorMigrationSQL(t, testDB, "up"))
			require.Equal(t, before, tronHistorySnapshot(t, testDB, "to_jsonb(t)"))
		})
	}
}

func TestSponsorProjectionMigrationRefusesActiveSigning(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"pending", "running"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			testDB, account, now := sponsorMigrationFixture(t)
			insertSponsorHistory(t, testDB, account, now)
			_, err := testDB.owner.Exec(
				t.Context(),
				`INSERT INTO ceremony_attempts
 (attempt_id,account_id,key_epoch,kind,state,request_bytes,request_hash,expires_at,started_at,created_at,updated_at)
 VALUES ($1,$2,0,'signing',$3,$4,$5,$6,$7,$8,$8)`,
				uuid.Must(
					uuid.NewV7(),
				),
				account,
				state,
				[]byte("exact request"),
				hashValue('a'),
				now.Add(time.Hour),
				liveStartedAt(state, now),
				now,
			)
			require.NoError(t, err)
			before := tronHistorySnapshot(t, testDB, "to_jsonb(t)")
			require.Error(t, applySponsorMigrationSQL(t, testDB, "up"))
			require.Equal(t, before, tronHistorySnapshot(t, testDB, "to_jsonb(t)"))
		})
	}
}

// TestCheckNamesAndDefaultsMigrationKeepsRowsAndRestoresTheOldShape applies the
// rename and the default drop to a database that already holds an account, a
// historical and a system audit event and the auth singleton, and requires
// every stored row to read back unchanged in both directions.
func TestCheckNamesAndDefaultsMigrationKeepsRowsAndRestoresTheOldShape(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "21")
	now := time.Date(2026, time.December, 7, 9, 0, 0, 0, time.UTC)
	_, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, now), now)
	require.NoError(t, err)

	var signerID uuid.UUID
	assertSignerIdentityPartyName(t, testDB.owner, now)
	require.NoError(t, testDB.owner.QueryRow(t.Context(), "SELECT signer_id FROM signer_identity").Scan(&signerID))
	// The first event leaves actor_kind to the default that predates the actor
	// columns; the second names it.
	_, err = testDB.owner.Exec(t.Context(), `
		INSERT INTO audit_events (
			event_id, signer_id, sequence, event_type, event_payload_hash,
			canonical_bytes, canonical_hash, identity_signature, created_at, updated_at
		) VALUES ($1, $2, 0, 'signer_initialized', '', 'e0', $3, 'signature', $4, $4)`,
		uuid.Must(uuid.NewV7()), signerID, hashValue('1'), now)
	require.NoError(t, err)
	_, err = testDB.owner.Exec(t.Context(), `
		INSERT INTO audit_events (
			actor_kind, event_id, signer_id, sequence, previous_event_hash, event_type,
			event_payload_hash, canonical_bytes, canonical_hash, identity_signature,
			created_at, updated_at
		) VALUES ('system', $1, $2, 1, $3, 'hub_paired', '', 'e1', $4, 'signature', $5, $5)`,
		uuid.Must(uuid.NewV7()), signerID, hashValue('1'), hashValue('2'), now)
	require.NoError(t, err)

	snapshot := func() string {
		t.Helper()
		var rows string
		require.NoError(t, testDB.owner.QueryRow(t.Context(), `
			SELECT (SELECT jsonb_agg(to_jsonb(a) ORDER BY account_id) FROM accounts a)::text
			    || (SELECT jsonb_agg(to_jsonb(e) ORDER BY sequence) FROM audit_events e)::text
			    || (SELECT jsonb_agg(to_jsonb(s)) FROM auth_settings s)::text`).Scan(&rows))

		return rows
	}
	constraintNames := func() []string {
		t.Helper()
		result, err := testDB.owner.Query(t.Context(), `
			SELECT conname FROM pg_catalog.pg_constraint
			WHERE conrelid = ANY (ARRAY['public.auth_users'::regclass, 'public.auth_settings'::regclass,
			                            'public.auth_sessions'::regclass, 'public.auth_totp'::regclass])
			  AND contype = 'c' ORDER BY conname`)
		require.NoError(t, err)
		names, err := pgx.CollectRows(result, pgx.RowTo[string])
		require.NoError(t, err)

		return names
	}
	defaults := func() map[string]bool {
		t.Helper()
		found := map[string]bool{}
		for _, column := range [][2]string{
			{"accounts", "key_epoch"}, {"audit_events", "actor_kind"},
			{"auth_settings", "totp_policy"}, {"auth_settings", "policy_version"},
		} {
			var has bool
			require.NoError(t, testDB.owner.QueryRow(t.Context(), `
				SELECT column_default IS NOT NULL FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2`,
				column[0], column[1]).Scan(&has))
			found[column[0]+"."+column[1]] = has
		}

		return found
	}

	before, oldNames := snapshot(), constraintNames()
	require.Contains(t, oldNames, "auth_users_check1")
	for _, present := range defaults() {
		require.True(t, present)
	}

	testDB.clone.Migrate(t, "goto", "22")
	require.Equal(t, before, snapshot())
	newNames := constraintNames()
	require.NotContains(t, newNames, "auth_users_check1")
	require.Contains(t, newNames, "auth_users_state_shape_check")
	require.Contains(t, newNames, "auth_sessions_idle_window_check")
	for key, present := range defaults() {
		require.False(t, present, key)
	}
	// With the default gone, an insert that omits the column is refused.
	_, err = testDB.owner.Exec(t.Context(), `
		INSERT INTO audit_events (
			event_id, signer_id, sequence, previous_event_hash, event_type,
			event_payload_hash, canonical_bytes, canonical_hash, identity_signature,
			created_at, updated_at
		) VALUES ($1, $2, 2, $3, 'hub_paired', '', 'e2', $4, 'signature', $5, $5)`,
		uuid.Must(uuid.NewV7()), signerID, hashValue('2'), hashValue('3'), now)
	require.Equal(t, "23502", postgresCode(t, err))

	testDB.clone.Migrate(t, "down", "1")
	require.Equal(t, before, snapshot())
	require.Equal(t, oldNames, constraintNames())
	for key, present := range defaults() {
		require.True(t, present, key)
	}
}

// The audit actor columns are dropped only when no event recorded an actor: a
// historical row loses nothing (its actor columns are NULL by constraint), and
// a system or human row would lose who acted.
func TestAuditActorDownRefusesRecordedActorsAndKeepsHistoricalRows(t *testing.T) {
	t.Parallel()
	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "16")
	now := time.Date(2026, time.December, 8, 9, 0, 0, 0, time.UTC)
	assertSignerIdentityPartyName(t, testDB.owner, now)
	var signerID uuid.UUID
	require.NoError(t, testDB.owner.QueryRow(t.Context(), "SELECT signer_id FROM signer_identity").Scan(&signerID))
	insertEvent := func(sequence int, actor string) {
		t.Helper()
		_, err := testDB.owner.Exec(t.Context(), `
			INSERT INTO audit_events (
				actor_kind, event_id, signer_id, sequence, previous_event_hash, event_type,
				event_payload_hash, canonical_bytes, canonical_hash, identity_signature,
				created_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, 'hub_paired', '', 'e', $6, 'signature', $7, $7)`,
			actor, uuid.Must(uuid.NewV7()), signerID, sequence,
			func() *string {
				if sequence == 0 {
					return nil
				}
				previous := hashValue('1')

				return &previous
			}(), hashValue(byte('2'+sequence)), now)
		require.NoError(t, err)
	}
	insertEvent(0, "historical_unknown")
	insertEvent(1, "system")

	raw, err := os.ReadFile("../../../database/postgres/migrations/000016_add_audit_actor.down.sql")
	require.NoError(t, err)
	tx, err := testDB.owner.Begin(t.Context())
	require.NoError(t, err)
	_, err = tx.Exec(t.Context(), string(raw))
	require.Error(t, err, "a downgrade that would drop a recorded actor must refuse")
	require.NoError(t, tx.Rollback(context.WithoutCancel(t.Context())))
	var kinds int
	require.NoError(
		t,
		testDB.owner.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE actor_kind = 'system'`).
			Scan(&kinds),
	)
	require.Equal(t, 1, kinds, "a refused downgrade must leave the events as they were")

	_, err = testDB.owner.Exec(t.Context(), `UPDATE audit_events SET actor_kind = 'historical_unknown'`)
	require.NoError(t, err)
	testDB.clone.Migrate(t, "down", "1")
}

// schemaSnapshot renders what the migrations define in the public schema:
// columns, constraints, indexes and their comments, triggers, functions and
// every table and column grant, each sorted so that the order objects were
// created in does not matter.
func schemaSnapshot(t *testing.T, conn *pgx.Conn) string {
	t.Helper()

	var snapshot string
	require.NoError(t, conn.QueryRow(t.Context(), `
		SELECT concat_ws(E'\n--\n',
			(SELECT string_agg(format('%s.%s %s null=%s default=%s generated=%s',
					c.table_name, c.column_name, c.data_type, c.is_nullable, c.column_default, c.generation_expression),
				E'\n' ORDER BY c.table_name, c.column_name)
			 FROM information_schema.columns c
			 WHERE c.table_schema = 'public' AND c.table_name <> 'schema_migrations'),
			(SELECT string_agg(format('%s %s %s', k.conrelid::regclass, k.conname, pg_get_constraintdef(k.oid)),
				E'\n' ORDER BY k.conrelid::regclass::text, k.conname)
			 FROM pg_catalog.pg_constraint k
			 JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace
			 WHERE n.nspname = 'public'),
			(SELECT string_agg(i.indexdef, E'\n' ORDER BY i.indexname)
			 FROM pg_catalog.pg_indexes i WHERE i.schemaname = 'public'),
			(SELECT string_agg(format('%s %s', x.relname, obj_description(x.oid, 'pg_class')),
				E'\n' ORDER BY x.relname)
			 FROM pg_catalog.pg_class x
			 JOIN pg_catalog.pg_namespace n ON n.oid = x.relnamespace
			 WHERE n.nspname = 'public' AND x.relkind = 'i' AND obj_description(x.oid, 'pg_class') IS NOT NULL),
			(SELECT string_agg(pg_get_triggerdef(g.oid), E'\n' ORDER BY g.tgname)
			 FROM pg_catalog.pg_trigger g
			 JOIN pg_catalog.pg_class r ON r.oid = g.tgrelid
			 JOIN pg_catalog.pg_namespace n ON n.oid = r.relnamespace
			 WHERE n.nspname = 'public' AND NOT g.tgisinternal),
			(SELECT string_agg(pg_get_functiondef(p.oid), E'\n' ORDER BY p.proname)
			 FROM pg_catalog.pg_proc p
			 JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
			 WHERE n.nspname = 'public'),
			(SELECT string_agg(format('%s %s %s', g.grantee, g.table_name, g.privilege_type),
				E'\n' ORDER BY g.grantee, g.table_name, g.privilege_type)
			 FROM information_schema.table_privileges g
			 WHERE g.table_schema = 'public' AND g.grantee IN ('vks_signer_api', 'vks_signer_signer')),
			(SELECT string_agg(format('%s %s.%s %s', g.grantee, g.table_name, g.column_name, g.privilege_type),
				E'\n' ORDER BY g.grantee, g.table_name, g.column_name, g.privilege_type)
			 FROM information_schema.column_privileges g
			 WHERE g.table_schema = 'public' AND g.grantee IN ('vks_signer_api', 'vks_signer_signer')))`,
	).Scan(&snapshot))

	return snapshot
}

// The four vault version migrations go down on an empty database to exactly
// the schema before them, and come back up to exactly the schema they make.
func TestVersionMigrationsRoundTripTheSchema(t *testing.T) {
	t.Parallel()

	requireMigrationsRoundTrip(t, 24, 28)
}

// Rows written the way the previous release writes them do not stop the
// version downs, and the downs keep them as they were.
func TestPreviousReleaseVaultRowsGoDownAndKeepTheirData(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	owner := testDB.owner
	fixture := versionSchema{owner: owner, now: time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)}
	invited := fixture.vault(t, "invited")
	accepted := fixture.vault(t, "accepted")

	rows := func() string {
		t.Helper()

		var rendered string
		require.NoError(t, owner.QueryRow(t.Context(), `
			SELECT string_agg(format('%s %s %s %s %s', vault_id, vault_hash, state, decision, expires_at),
				E'\n' ORDER BY vault_id)
			FROM vaults`).Scan(&rendered))

		return rendered
	}
	before := rows()

	testDB.clone.Migrate(t, "goto", "24")
	require.Equal(t, before, rows())

	testDB.clone.Migrate(t, "up")
	require.Equal(t, before, rows())
	require.Contains(t, before, invited.String())
	require.Contains(t, before, accepted.String())
}

// The three backup migrations go down on an empty database to exactly the
// schema before them, and come back up to exactly the schema they make.
func TestBackupMigrationsRoundTripTheSchema(t *testing.T) {
	t.Parallel()

	requireMigrationsRoundTrip(t, 28, 31)
}

// The migration that keeps the acceptances of a first version goes down on
// an empty database to exactly the schema before it, the earlier vaults
// guard included, and comes back up to exactly the schema it makes.
func TestTheRootEntryMigrationRoundTripsTheSchema(t *testing.T) {
	t.Parallel()

	requireMigrationsRoundTrip(t, 31, 32)
}

// requireMigrationsRoundTrip builds the schema at first from the ups alone,
// then takes the same database up to last, steps down one migration at a
// time to first, and back up: each down changes the schema, the downs leave
// exactly the schema the ups to first build, and the ups rebuild exactly the
// schema at last. It holds one database, as every test here does.
func requireMigrationsRoundTrip(t *testing.T, first, last int) {
	t.Helper()

	testDB := newTestDatabase(t)

	// The earlier schema as its own ups build it, not as these downs leave it.
	testDB.clone.Migrate(t, "down", "-all")
	testDB.clone.Migrate(t, "up", strconv.Itoa(first))
	previous := schemaSnapshot(t, testDB.owner)

	testDB.clone.Migrate(t, "goto", strconv.Itoa(last))
	current := schemaSnapshot(t, testDB.owner)
	require.NotEqual(t, previous, current)

	for step := range last - first {
		testDB.clone.Migrate(t, "down", "1")
		require.NotEqual(t, current, schemaSnapshot(t, testDB.owner), "down step %d changed nothing", step+1)
	}

	require.Equal(t, previous, schemaSnapshot(t, testDB.owner), "the downs did not restore the earlier schema")

	testDB.clone.Migrate(t, "goto", strconv.Itoa(last))
	require.Equal(t, current, schemaSnapshot(t, testDB.owner), "the ups did not rebuild the same schema")
}

// downSQL reads one down file, to run it inside a transaction the test rolls
// back, so that a refusal leaves the database as it was.
func downSQL(t *testing.T, name string) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "database", "postgres", "migrations", name+".down.sql"))
	require.NoError(t, err)

	return string(raw)
}

// Each down refuses while its tables hold what the node would otherwise lose,
// and the vaults down refuses on every row the earlier schema cannot hold.
// TestPreviousReleaseVaultRowsGoDownAndKeepTheirData covers the rows that do
// not stop it.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection per role.
func TestVersionMigrationDownsRefuseWhileTheyHoldData(t *testing.T) {
	t.Parallel()

	schema := newVersionSchema(t, newTestDatabase(t))
	vaultID := schema.vault(t, "accepted")
	hash, _ := schema.invitedVersion(t, vaultID)

	refuses := func(t *testing.T, migration string, seed ...string) {
		t.Helper()

		err := inRollback(t, schema.owner, func(tx pgx.Tx) error {
			for _, statement := range seed {
				_, err := tx.Exec(t.Context(), statement)
				require.NoError(t, err)
			}

			_, err := tx.Exec(t.Context(), downSQL(t, migration))

			return err
		})
		require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")
	}

	memory := versionGrantFixture{versionSchema: schema, vaultID: vaultID, stored: hash, uninvited: hash}
	for _, table := range []string{
		"vault_known_participants", "vault_removed_participants", "vault_conflicts", "vault_removal_records",
		"vault_hash_only_acceptances", "vault_pending_lineages",
	} {
		t.Run("memory with a row in "+table, func(t *testing.T) {
			statement, arguments := memory.participantInsert(t, table)
			err := inRollback(t, schema.owner, func(tx pgx.Tx) error {
				_, err := tx.Exec(t.Context(), statement, arguments...)
				require.NoError(t, err)

				_, err = tx.Exec(t.Context(), downSQL(t, "000028_create_vault_memory"))

				return err
			})
			require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")
		})
	}

	t.Run("invitations with an invitation", func(t *testing.T) {
		refuses(t, "000027_create_vault_invitations")
	})

	t.Run("versions with a version", func(t *testing.T) {
		refuses(t, "000026_create_vault_versions")
	})

	// Each seed is literal SQL over the accepted vault above or one new row.
	// The joined vault is reached the only way there is: joining, a proposal,
	// the managers' acceptance, then the update.
	joiningID, joinedHash := uuid.Must(uuid.NewV7()), randomHash(t)
	joining := fmt.Sprintf(`INSERT INTO vaults (received_at, vault_id, expires_at, vault_hash, created_at, state,
		updated_at, manifest_canonical) VALUES (now(), '%s', now(), '%s', now(), 'joining', now(), 'm')`,
		joiningID, randomHash(t))
	for name, seed := range map[string][]string{
		"a joining vault": {joining},
		"a joined vault": {
			joining,
			fmt.Sprintf(`INSERT INTO vault_versions (expires_at, vault_hash, received_at, vault_id, status_at,
				sequence, previous_vault_hash, manifest_canonical, status)
				VALUES (now(), '%s', now(), '%s', now(), 1, '%s', 'm', 'pending')`, joinedHash, joiningID, randomHash(t)),
			fmt.Sprintf(`INSERT INTO vault_invitations (manager_decided_at, invitation_id, expires_at, vault_hash,
				received_at, vault_id, created_at, manager_decision, updated_at, manager_artifact_bytes,
				manager_artifact_hash)
				VALUES (now(), '%s', now(), '%s', now(), '%s', now(), 'accepted', now(), 'a', '%s')`,
				uuid.Must(uuid.NewV7()), joinedHash, joiningID, randomHash(t)),
			fmt.Sprintf(`UPDATE vaults SET state = 'joined', final_sequence = 1 WHERE vault_id = '%s'`, joiningID),
		},
		"a chain past version 0": {fmt.Sprintf(`UPDATE vaults SET final_sequence = 1 WHERE vault_id = '%s'`, vaultID)},
		"a seat given up": {
			fmt.Sprintf(`UPDATE vaults SET membership = 'replaced' WHERE vault_id = '%s'`, vaultID),
		},
		"a restore mark": {
			fmt.Sprintf(`UPDATE vaults SET restored_from_backup = true WHERE vault_id = '%s'`, vaultID),
		},
	} {
		t.Run("vaults with "+name, func(t *testing.T) {
			refuses(t, "000025_alter_vaults_version_state", seed...)
		})
	}
}

// backupFixture is a migrated database with the statements that store one
// row of each backup table, the way the signer process stores them.
type backupFixture struct {
	*versionSchema
}

func newBackupFixture(t *testing.T, testDB *testDatabase) backupFixture {
	t.Helper()

	return backupFixture{versionSchema: newVersionSchema(t, testDB)}
}

func randomBytes(t *testing.T, size int) []byte {
	t.Helper()

	value := make([]byte, size)
	_, err := rand.Read(value)
	require.NoError(t, err)

	return value
}

func (f backupFixture) recoveryKeyInsert(t *testing.T, vaultID uuid.UUID, issue int64) (string, []any) {
	t.Helper()

	return `INSERT INTO recovery_keys (
			vault_id, issue, public_key, sealed_private_key, announcement_canonical, announcement_signature,
			created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		[]any{
			vaultID, issue, randomBytes(t, 65), []byte("sealed recovery key"), []byte("announcement"),
			randomBytes(t, 64), f.now,
		}
}

func (f backupFixture) seenInsert(t *testing.T, vaultID uuid.UUID) (string, []any) {
	t.Helper()

	return `INSERT INTO recovery_keys_seen (
			vault_id, signer_id, issue, public_key, held_issues, announcement_canonical, announcement_signature,
			raised_at, updated_at
		) VALUES ($1, $2, 1, $3, '{1}', $4, $5, $6, $6)`,
		[]any{vaultID, uuid.Must(uuid.NewV7()), randomBytes(t, 65), []byte("announcement"), randomBytes(t, 64), f.now}
}

func (f backupFixture) accountInsert(vaultID, accountID uuid.UUID) (string, []any) {
	return `INSERT INTO backup_accounts (account_id, vault_id, greatest_round_id, updated_at)
		VALUES ($1, $2, $3, $4)`,
		[]any{accountID, vaultID, uuid.Must(uuid.NewV7()), f.now}
}

// account stores the backup record of a new account of the vault.
func (f backupFixture) account(t *testing.T, vaultID uuid.UUID) uuid.UUID {
	t.Helper()

	accountID := uuid.Must(uuid.NewV7())
	statement, arguments := f.accountInsert(vaultID, accountID)
	_, err := f.owner.Exec(t.Context(), statement, arguments...)
	require.NoError(t, err)

	return accountID
}

// roundInsert stores a round in the given state with the columns that state
// requires.
func (f backupFixture) roundInsert(
	t *testing.T, vaultID, accountID, roundID uuid.UUID, state string,
) (string, []any) {
	t.Helper()

	var (
		attestation, attestationSignature, result []byte
		attestedAt, confirmedAt                   *time.Time
	)

	if state != "started" {
		attestation, attestationSignature, attestedAt = []byte("attestation"), randomBytes(t, 64), &f.now
	}

	if state == "confirmed" {
		result, confirmedAt = []byte("result"), &f.now
	}

	return `INSERT INTO backup_rounds (
			account_id, round_id, vault_id, vault_hash, key_set_hash, certificate_hash, state,
			attestation_canonical, attestation_signature, result_canonical, started_at, attested_at, confirmed_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		[]any{
			accountID, roundID, vaultID, randomHash(t), randomHash(t), randomHash(t), state,
			attestation, attestationSignature, result, f.now, attestedAt, confirmedAt,
		}
}

func (f backupFixture) round(t *testing.T, vaultID, accountID uuid.UUID, state string) uuid.UUID {
	t.Helper()

	roundID := uuid.Must(uuid.NewV7())
	statement, arguments := f.roundInsert(t, vaultID, accountID, roundID, state)
	_, err := f.owner.Exec(t.Context(), statement, arguments...)
	require.NoError(t, err)

	return roundID
}

func (backupFixture) roundKeyInsert(t *testing.T, accountID, roundID uuid.UUID, seat string) (string, []any) {
	t.Helper()

	return `INSERT INTO backup_round_keys (account_id, round_id, seat, signer_id, issue, public_key)
		VALUES ($1, $2, $3, $4, 1, $5)`,
		[]any{accountID, roundID, seat, uuid.Must(uuid.NewV7()), randomBytes(t, 65)}
}

func (f backupFixture) copyInsert(t *testing.T, accountID, roundID uuid.UUID, seat string) (string, []any) {
	t.Helper()

	return `INSERT INTO backup_copies (
			account_id, round_id, seat, signer_id, backup_hash, own_public_share, canonical, identity_signature,
			stored_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		[]any{
			accountID, roundID, seat, uuid.Must(uuid.NewV7()), randomHash(t), randomBytes(t, 33),
			[]byte("share backup"), randomBytes(t, 64), f.now,
		}
}

func (f backupFixture) pinInsert(t *testing.T, accountID uuid.UUID, seat string) (string, []any) {
	t.Helper()

	return `INSERT INTO backup_pins (account_id, seat, own_public_share, pinned_at) VALUES ($1, $2, $3, $4)`,
		[]any{accountID, seat, randomBytes(t, 33), f.now}
}

func (f backupFixture) exec(t *testing.T, statement string, arguments []any) {
	t.Helper()

	_, err := f.owner.Exec(t.Context(), statement, arguments...)
	require.NoError(t, err)
}

// An account has at most one round the node started and has not attested:
// a second one is refused by the database, whatever the caller thinks.
func TestOneUnattestedRoundPerAccount(t *testing.T) {
	t.Parallel()

	fixture := newBackupFixture(t, newTestDatabase(t))
	vaultID := fixture.vault(t, "accepted")
	accountID := fixture.account(t, vaultID)
	fixture.round(t, vaultID, accountID, "started")
	fixture.round(t, vaultID, accountID, "attested")
	fixture.round(t, vaultID, accountID, "confirmed")
	fixture.round(t, vaultID, fixture.account(t, vaultID), "started")

	statement, arguments := fixture.roundInsert(t, vaultID, accountID, uuid.Must(uuid.NewV7()), "started")
	_, err := execInRollback(t, fixture.signer, statement, arguments...)
	require.Equal(t, "23505", postgresCode(t, err))
	require.ErrorContains(t, err, "backup_rounds_one_started_per_account_key")
}

// A round that still holds a copy cannot be deleted: a copy goes only by its
// own deletion.
func TestARoundWithCopiesCannotBeDeleted(t *testing.T) {
	t.Parallel()

	fixture := newBackupFixture(t, newTestDatabase(t))
	vaultID := fixture.vault(t, "accepted")
	accountID := fixture.account(t, vaultID)
	roundID := fixture.round(t, vaultID, accountID, "attested")
	statement, arguments := fixture.copyInsert(t, accountID, roundID, "seat-1")
	fixture.exec(t, statement, arguments)

	_, err := execInRollback(t, fixture.signer,
		`DELETE FROM backup_rounds WHERE account_id = $1 AND round_id = $2`, accountID, roundID)
	require.Equal(t, "23001", postgresCode(t, err), "restrict_violation")
	require.ErrorContains(t, err, "backup_copies_round_fkey")
}

// The key set of a round is part of the round and is deleted with it.
func TestRoundKeysGoWithTheirRound(t *testing.T) {
	t.Parallel()

	fixture := newBackupFixture(t, newTestDatabase(t))
	vaultID := fixture.vault(t, "accepted")
	accountID := fixture.account(t, vaultID)
	roundID := fixture.round(t, vaultID, accountID, "attested")
	kept := fixture.round(t, vaultID, accountID, "confirmed")

	for _, round := range []uuid.UUID{roundID, kept} {
		for _, seat := range []string{"seat-1", "seat-2"} {
			statement, arguments := fixture.roundKeyInsert(t, accountID, round, seat)
			fixture.exec(t, statement, arguments)
		}
	}

	_, err := fixture.signer.Exec(t.Context(),
		`DELETE FROM backup_rounds WHERE account_id = $1 AND round_id = $2`, accountID, roundID)
	require.NoError(t, err)

	var gone, left int
	require.NoError(t, fixture.owner.QueryRow(t.Context(), `
		SELECT count(*) FILTER (WHERE round_id = $2), count(*) FILTER (WHERE round_id = $3)
		FROM backup_round_keys WHERE account_id = $1`, accountID, roundID, kept).Scan(&gone, &left))
	require.Zero(t, gone, "the deleted round's keys must go with it")
	require.Equal(t, 2, left, "another round's keys must stay")
}

// A round's state says which of its columns are set: an attested round
// carries its attestation, a confirmed one its result, a started one neither.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection.
func TestRoundShapeChecks(t *testing.T) {
	t.Parallel()

	fixture := newBackupFixture(t, newTestDatabase(t))
	vaultID := fixture.vault(t, "accepted")
	accountID := fixture.account(t, vaultID)

	for _, state := range []string{"started", "attested", "confirmed"} {
		t.Run("a complete "+state+" round is stored", func(t *testing.T) {
			statement, arguments := fixture.roundInsert(t, vaultID, accountID, uuid.Must(uuid.NewV7()), state)
			_, err := execInRollback(t, fixture.signer, statement, arguments...)
			require.NoError(t, err)
		})
	}

	// Each case stores a round and then rewrites one column the way a broken
	// writer would.
	for _, tc := range []struct {
		name       string
		state      string
		rewrite    string
		constraint string
	}{
		{"attested without an attestation", "attested",
			`attestation_canonical = NULL, attestation_signature = NULL, attested_at = NULL`,
			"backup_rounds_attestation_shape_check"},
		{"attested without its time", "attested", `attested_at = NULL`, "backup_rounds_attestation_shape_check"},
		{"attested without the signature", "attested", `attestation_signature = NULL`,
			"backup_rounds_attestation_shape_check"},
		{"started with an attestation", "attested", `state = 'started'`, "backup_rounds_attestation_shape_check"},
		{"confirmed without a result", "attested", `state = 'confirmed', confirmed_at = $3`,
			"backup_rounds_result_shape_check"},
		{"confirmed without its time", "confirmed", `confirmed_at = NULL`, "backup_rounds_result_shape_check"},
		{"attested with a result", "confirmed", `state = 'attested'`, "backup_rounds_result_shape_check"},
		{"an unknown state", "attested", `state = 'superseded'`, "backup_rounds_state_check"},
		{"a copy without its signature", "attested", `own_copy_canonical = 'copy'`,
			"backup_rounds_own_copy_shape_check"},
		{"a malformed key set hash", "attested", `key_set_hash = 'sha256:short'`, "backup_rounds_key_set_hash_check"},
		{"a malformed vault hash", "attested", `vault_hash = 'sha256:short'`, "backup_rounds_vault_hash_check"},
		{"a malformed certificate hash", "attested", `certificate_hash = 'sha256:short'`,
			"backup_rounds_certificate_hash_check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roundID := uuid.Must(uuid.NewV7())
			statement, arguments := fixture.roundInsert(t, vaultID, accountID, roundID, tc.state)
			err := inRollback(t, fixture.owner, func(tx pgx.Tx) error {
				_, err := tx.Exec(t.Context(), statement, arguments...)
				require.NoError(t, err)

				rewriteArguments := []any{accountID, roundID}
				if strings.Contains(tc.rewrite, "$3") {
					rewriteArguments = append(rewriteArguments, fixture.now)
				}

				_, err = tx.Exec(t.Context(), `UPDATE backup_rounds SET `+tc.rewrite+`
					WHERE account_id = $1 AND round_id = $2`, rewriteArguments...)

				return err
			})
			requireRefusedBy(t, err, tc.constraint)
		})
	}
}

// Each backup down refuses while any of its tables holds a row: recovery
// keys, rounds and copies exist nowhere else on this node.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection.
func TestBackupDownsRefuseWhileRowsExist(t *testing.T) {
	t.Parallel()

	fixture := newBackupFixture(t, newTestDatabase(t))
	vaultID := fixture.vault(t, "accepted")

	// Each seed stores rows of the named table and whatever they reference,
	// inside the transaction the down then runs in.
	type seed func(t *testing.T, tx pgx.Tx)
	insert := func(statement string, arguments []any) seed {
		return func(t *testing.T, tx pgx.Tx) {
			t.Helper()

			_, err := tx.Exec(t.Context(), statement, arguments...)
			require.NoError(t, err)
		}
	}
	accountID, roundID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	account := insert(fixture.accountInsert(vaultID, accountID))
	round := insert(fixture.roundInsert(t, vaultID, accountID, roundID, "attested"))

	// A round cannot be stored without its account row, nor a round key
	// without its round, so the backup_rounds and backup_round_keys cases
	// hold an account row as well: they prove that the down refuses while a
	// round or a key set is stored, not which of its checks refuses.
	for _, tc := range []struct {
		migration string
		rows      string
		seeds     []seed
	}{
		{"000029_create_recovery_keys", "a recovery key", []seed{insert(fixture.recoveryKeyInsert(t, vaultID, 1))}},
		{"000029_create_recovery_keys", "a verified announcement", []seed{insert(fixture.seenInsert(t, vaultID))}},
		{"000030_create_backup_rounds", "a backup account alone", []seed{account}},
		{"000030_create_backup_rounds", "a round and its account", []seed{account, round}},
		{"000030_create_backup_rounds", "a round key, its round and its account", []seed{
			account, round, insert(fixture.roundKeyInsert(t, accountID, roundID, "seat-1")),
		}},
		{"000031_create_backup_copies", "a copy", []seed{
			account, round, insert(fixture.copyInsert(t, accountID, roundID, "seat-1")),
		}},
		{"000031_create_backup_copies", "a pin", []seed{
			account, insert(fixture.pinInsert(t, accountID, "seat-1")),
		}},
	} {
		t.Run(tc.migration+" with "+tc.rows, func(t *testing.T) {
			err := inRollback(t, fixture.owner, func(tx pgx.Tx) error {
				for _, apply := range tc.seeds {
					apply(t, tx)
				}

				_, err := tx.Exec(t.Context(), downSQL(t, tc.migration))

				return err
			})
			require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")
		})
	}
}

// byteBound is one bounded bytea column of a backup table: the shortest and
// the longest value it stores, by the name of the CHECK that bounds it. A
// longest of zero means no upper bound.
type byteBound struct {
	table, column string
	shortest      int
	longest       int
	constraint    string
}

// The schema bounds every byte string a backup table stores, so that no
// writer can store more than the artifacts it holds can be.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one rollback-only connection.
func TestStoredBackupBytesAreBounded(t *testing.T) {
	t.Parallel()

	fixture := newBackupFixture(t, newTestDatabase(t))
	vaultID := fixture.vault(t, "accepted")
	accountID := fixture.account(t, vaultID)

	// seed stores one row of the table in the transaction, in the round state
	// whose shape lets the column hold a value.
	seed := func(t *testing.T, tx pgx.Tx, table string) {
		t.Helper()

		var (
			statement string
			arguments []any
		)

		switch table {
		case "recovery_keys":
			statement, arguments = fixture.recoveryKeyInsert(t, vaultID, 1)
		case "recovery_keys_seen":
			statement, arguments = fixture.seenInsert(t, vaultID)
		default:
			statement, arguments = fixture.roundInsert(t, vaultID, accountID, uuid.Must(uuid.NewV7()), "confirmed")
		}

		_, err := tx.Exec(t.Context(), statement, arguments...)
		require.NoError(t, err)
	}

	// The own copy and its signature are stored together; each probe of one
	// sets the other to a valid value.
	partner := map[string]string{
		"own_copy_canonical": "own_copy_signature = '\\x" + strings.Repeat("ab", 64) + "'::bytea",
		"own_copy_signature": "own_copy_canonical = 'copy'::bytea",
	}

	for _, bound := range []byteBound{
		{"recovery_keys", "announcement_canonical", 1, 2048, "recovery_keys_announcement_canonical_check"},
		{"recovery_keys_seen", "announcement_canonical", 1, 2048, "recovery_keys_seen_announcement_canonical_check"},
		{"backup_rounds", "own_copy_canonical", 1, 270336, "backup_rounds_own_copy_canonical_check"},
		{"backup_rounds", "own_copy_signature", 64, 64, "backup_rounds_own_copy_signature_check"},
		{"backup_rounds", "attestation_canonical", 1, 2048, "backup_rounds_attestation_canonical_check"},
		{"backup_rounds", "attestation_signature", 64, 64, "backup_rounds_attestation_signature_check"},
		{"backup_rounds", "result_canonical", 1, 16384, "backup_rounds_result_canonical_check"},
		{"backup_rounds", "certificate_file", 1, 0, "backup_rounds_certificate_file_check"},
	} {
		store := func(t *testing.T, size int) error {
			t.Helper()

			set := bound.column + ` = $1`
			if other, found := partner[bound.column]; found {
				set += `, ` + other
			}

			return inRollback(t, fixture.owner, func(tx pgx.Tx) error {
				seed(t, tx, bound.table)

				_, err := tx.Exec(t.Context(), `UPDATE `+bound.table+` SET `+set, make([]byte, size))

				return err
			})
		}

		name := bound.table + "." + bound.column
		t.Run(name+" stores its shortest value", func(t *testing.T) {
			require.NoError(t, store(t, bound.shortest))
		})
		t.Run(name+" refuses an empty value", func(t *testing.T) {
			requireRefusedBy(t, store(t, 0), bound.constraint)
		})

		if bound.shortest > 1 {
			t.Run(name+" refuses a byte short", func(t *testing.T) {
				requireRefusedBy(t, store(t, bound.shortest-1), bound.constraint)
			})
		}

		if bound.longest > 0 {
			t.Run(name+" stores its longest value", func(t *testing.T) {
				require.NoError(t, store(t, bound.longest))
			})
			t.Run(name+" refuses a byte over", func(t *testing.T) {
				requireRefusedBy(t, store(t, bound.longest+1), bound.constraint)
			})
		}
	}
}

// acceptanceRow is one account's acceptance as the migration fills it, read
// either from the account's certificate row and its account row or from its
// acceptance row.
type acceptanceRow struct {
	vaultID         uuid.UUID
	keyEpoch        int64
	certificateHash string
	acceptanceBytes []byte
	acceptanceHash  string
	acceptedAt      time.Time
}

// certificateRowOf reads the acceptance the account's certificate row of its
// greatest key epoch holds, under the account's vault.
func certificateRowOf(t *testing.T, conn *pgx.Conn, accountID uuid.UUID) acceptanceRow {
	t.Helper()

	var row acceptanceRow
	require.NoError(t, conn.QueryRow(t.Context(), `
		SELECT a.vault_id, c.key_epoch, c.certificate_hash, c.acceptance_bytes, c.acceptance_hash, c.created_at
		FROM account_certificates AS c
		JOIN accounts AS a ON a.account_id = c.account_id
		WHERE c.account_id = $1
		ORDER BY c.key_epoch DESC
		LIMIT 1`, accountID).Scan(
		&row.vaultID, &row.keyEpoch, &row.certificateHash, &row.acceptanceBytes, &row.acceptanceHash, &row.acceptedAt))

	return row
}

func acceptanceRowOf(t *testing.T, conn *pgx.Conn, accountID uuid.UUID) acceptanceRow {
	t.Helper()

	var row acceptanceRow
	require.NoError(t, conn.QueryRow(t.Context(), `
		SELECT vault_id, key_epoch, certificate_hash, acceptance_bytes, acceptance_hash, accepted_at
		FROM account_acceptances
		WHERE account_id = $1`, accountID).Scan(
		&row.vaultID, &row.keyEpoch, &row.certificateHash, &row.acceptanceBytes, &row.acceptanceHash, &row.acceptedAt))

	return row
}

func hasAcceptance(t *testing.T, conn *pgx.Conn, accountID uuid.UUID) bool {
	t.Helper()

	var found bool
	require.NoError(t, conn.QueryRow(t.Context(),
		`SELECT EXISTS (SELECT 1 FROM account_acceptances WHERE account_id = $1)`, accountID).Scan(&found))

	return found
}

func count(t *testing.T, conn *pgx.Conn, table string) int {
	t.Helper()

	var rows int
	require.NoError(t, conn.QueryRow(t.Context(), "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&rows))

	return rows
}

// acceptanceSchema builds accounts as the database's owner, the way the
// signer process leaves them, under the schema before the acceptance rows.
type acceptanceSchema struct {
	owner *pgx.Conn
	now   time.Time
	label int
}

// certified stores the account's certificate row at key epoch 0 with its own
// acceptance, distinct from every other one this schema stores. The row was
// updated after it was created, so the two times differ.
func (s *acceptanceSchema) certified(t *testing.T, accountID uuid.UUID) string {
	t.Helper()

	s.label++
	certificate := fmt.Sprintf("certificate %d of %s", s.label, accountID)
	acceptance := fmt.Sprintf("acceptance %d of %s", s.label, accountID)
	hash := hashOf(certificate)
	createdAt := s.now.Add(time.Duration(s.label) * time.Minute)
	_, err := s.owner.Exec(t.Context(), `
		INSERT INTO account_certificates (
			account_id, key_epoch, certificate_bytes, certificate_hash,
			acceptance_bytes, acceptance_hash, created_at, updated_at
		) VALUES ($1, 0, $2, $3, $4, $5, $6, $7)`,
		accountID, []byte(certificate), hash, []byte(acceptance), hashOf(acceptance),
		createdAt, createdAt.Add(time.Second))
	require.NoError(t, err)

	return hash
}

// account stores a provisioning account of the vault.
func (s *acceptanceSchema) account(t *testing.T, vaultID uuid.UUID) uuid.UUID {
	t.Helper()

	accountID, err := insertAccount(t, s.owner, vaultID, s.now)
	require.NoError(t, err)

	return accountID
}

// active stores an account of the vault active under its certificate.
func (s *acceptanceSchema) active(t *testing.T, vaultID uuid.UUID) uuid.UUID {
	t.Helper()

	accountID := s.account(t, vaultID)
	_, err := s.owner.Exec(t.Context(), `
		UPDATE accounts
		SET state = 'active', public_key = $2, address = '0x9f26', active_certificate_hash = $3
		WHERE account_id = $1`, accountID, make([]byte, 65), s.certified(t, accountID))
	require.NoError(t, err)

	return accountID
}

// failed stores an account of the vault that failed after it accepted its
// certificate.
func (s *acceptanceSchema) failed(t *testing.T, vaultID uuid.UUID) uuid.UUID {
	t.Helper()

	accountID := s.account(t, vaultID)
	s.certified(t, accountID)
	_, err := s.owner.Exec(t.Context(), `
		UPDATE accounts SET state = 'failed', failure_code = 'SELF_TEST_FAILED' WHERE account_id = $1`, accountID)
	require.NoError(t, err)

	return accountID
}

// Every account that stored a certificate gets the row of its greatest key
// epoch under its own vault, accepted when the certificate row was created,
// whatever its state; an account that accepted no certificate gets none.
func TestTheAcceptanceRowsAreFilledFromTheNodesCertificates(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	owner := testDB.owner
	testDB.clone.Migrate(t, "goto", "39")

	schema := &acceptanceSchema{owner: owner, now: time.Date(2026, time.December, 26, 9, 0, 0, 0, time.UTC)}
	vaultID := freshVault(t, owner, schema.now)
	otherVaultID := freshVault(t, owner, schema.now)
	first := schema.active(t, vaultID)
	second := schema.active(t, otherVaultID)
	failed := schema.failed(t, vaultID)
	accepting := schema.account(t, vaultID)
	schema.certified(t, accepting)
	// A vault holds one unfinished account, so the account that accepted
	// nothing has a vault of its own.
	provisioning := schema.account(t, freshVault(t, owner, schema.now))
	vaultOf := map[uuid.UUID]uuid.UUID{first: vaultID, second: otherVaultID, failed: vaultID, accepting: vaultID}

	testDB.clone.Migrate(t, "up")

	require.Equal(t, 4, count(t, owner, "account_acceptances"))
	for id, vault := range vaultOf {
		filled := acceptanceRowOf(t, owner, id)
		require.Equal(t, certificateRowOf(t, owner, id), filled)
		require.Equal(t, vault, filled.vaultID, "the row is not under the account's vault")

		var createdAt, updatedAt time.Time
		require.NoError(t, owner.QueryRow(t.Context(),
			`SELECT created_at, updated_at FROM account_certificates WHERE account_id = $1`, id).
			Scan(&createdAt, &updatedAt))
		require.NotEqual(t, createdAt, updatedAt, "the seeded row does not tell its times apart")
		require.Equal(t, createdAt, filled.acceptedAt)
	}
	require.False(t, hasAcceptance(t, owner, provisioning))
}

// The acceptance migration goes down on an empty database to exactly the
// schema before it, and comes back up to exactly the schema it makes.
func TestTheAcceptanceMigrationRoundTripsTheSchema(t *testing.T) {
	t.Parallel()

	requireMigrationsRoundTrip(t, 39, 40)
}

// The down refuses while an acceptance row is not a copy of a certificate
// row: a hub holds its bytes, and a signature made again would differ. With
// only the rows the migration filled, it runs.
func TestTheAcceptanceDownRefusesAnAcceptanceKeptNowhereElse(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	owner := testDB.owner
	testDB.clone.Migrate(t, "goto", "39")

	schema := &acceptanceSchema{owner: owner, now: time.Date(2026, time.December, 26, 9, 0, 0, 0, time.UTC)}
	vaultID := freshVault(t, owner, schema.now)
	schema.active(t, vaultID)

	testDB.clone.Migrate(t, "up")
	require.Equal(t, 1, count(t, owner, "account_acceptances"))

	down := func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), downSQL(t, "000040_create_account_acceptances"))

		return err
	}

	require.NoError(t, inRollback(t, owner, down), "the down with only copies of certificate rows must run")

	_, err := owner.Exec(t.Context(), `
		INSERT INTO account_acceptances (
			account_id, vault_id, key_epoch, certificate_hash, acceptance_bytes, acceptance_hash, accepted_at
		) VALUES ($1, $2, 1, $3, $4, $5, $6)`,
		uuid.Must(uuid.NewV7()), vaultID, hashOf("certificate kept nowhere else"),
		[]byte("acceptance kept nowhere else"), hashOf("acceptance kept nowhere else"), schema.now)
	require.NoError(t, err)

	err = inRollback(t, owner, down)
	require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")
	require.ErrorContains(t, err, "account acceptances not kept elsewhere prevent downgrade")
	require.Equal(t, 2, count(t, owner, "account_acceptances"), "the table stays")
}

// successorSchema stores transfer rows as the signer process stores them,
// through the repositories on the owner's connection, under one vault.
type successorSchema struct {
	owner   *pgx.Conn
	handle  postgres.Handle
	vaultID ids.VaultID
	now     time.Time
}

func newSuccessorSchema(t *testing.T, testDB *testDatabase) *successorSchema {
	t.Helper()

	now := time.Date(2026, time.December, 26, 9, 0, 0, 0, time.UTC)

	return &successorSchema{
		owner: testDB.owner, handle: postgres.NewHandle(testDB.owner),
		vaultID: ids.VaultID(freshVault(t, testDB.owner, now)), now: now,
	}
}

// try is a try of the account at the key epoch, its manifest standing in as
// bytes the repository does not read.
func (s *successorSchema) try(accountID ids.AccountID, keyEpoch uint64, role transfer.Role) transfer.Try {
	label := fmt.Sprintf("%s at %d", accountID, keyEpoch)

	return transfer.Try{
		AccountID: accountID, KeyEpoch: keyEpoch, VaultID: s.vaultID,
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), Manifest: []byte("manifest " + label),
		ManifestHash: hashOf("manifest " + label), TargetHash: hashOf("target " + label),
		BaseCertificateHash: hashOf("base " + label), BaseKeyEpoch: keyEpoch - 1, Role: role,
		OwnSeat: "seat-1", ExpiresAt: s.now.Add(time.Hour), AdmittedAt: s.now,
	}
}

func (s *successorSchema) do(t *testing.T, fn func(ctx context.Context) error) {
	t.Helper()

	require.NoError(t, postgres.NewManager(s.handle).Do(t.Context(), fn))
}

// storedTry stores a try with one answer and one self-test of its own.
func (s *successorSchema) storedTry(t *testing.T, value transfer.Try) transfer.SelfTest {
	t.Helper()

	selfTestID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	selfTest := transfer.SelfTest{
		AttemptID: selfTestID, AccountID: value.AccountID, KeyEpoch: value.KeyEpoch, TryAttemptID: value.AttemptID,
		Quorum: []ids.SignerID{ids.NewSignerID()}, RequestBytes: []byte("request " + selfTestID.String()),
		RequestHash: hashOf("request " + selfTestID.String()), ExpiresAt: s.now.Add(2 * time.Minute),
		ParentExpiresAt: s.now.Add(transfer.MaxSelfTestLifetime), CreatedAt: s.now,
	}

	s.do(t, func(ctx context.Context) error {
		tries := postgres.NewTransferRepo(s.handle)

		inserted, err := tries.PutTry(ctx, value)
		require.True(t, inserted)

		if err != nil {
			return err
		}

		_, err = s.owner.Exec(ctx, `
			INSERT INTO transfer_answers (account_id, key_epoch, attempt_id, seat, backup_hash, part_canonical,
			                              part_signature, stored_at)
			VALUES ($1, $2, $3, 'seat-2', $4, 'part', $5, $6)`,
			value.AccountID.UUID(), int64(value.KeyEpoch), value.AttemptID.UUID(),
			hashOf("copy of "+value.AttemptID.String()), fixedBytes(0x5a, 64), s.now)
		if err != nil {
			return err
		}

		adopted, err := postgres.NewSelfTestRepo(s.handle).Put(ctx, selfTest)
		require.True(t, adopted)

		return err
	})

	return selfTest
}

// restoredShare stores a restored share of the try, attached to it, its
// sealed bytes and own public share standing in as bytes the repository
// does not read.
func (s *successorSchema) restoredShare(t *testing.T, value transfer.Try) {
	t.Helper()

	sealed := secret.Sealed{
		KDFVersion: 1, WrappedDEK: fixedBytes(0x71, 40), DEKNonce: fixedBytes(0x71, 12),
		Nonce: fixedBytes(0x71, 12), Ciphertext: fixedBytes(0x71, 64),
	}.Encode()

	_, err := s.owner.Exec(t.Context(), `
		INSERT INTO restored_shares (account_id, key_epoch, attempt_id, seat, suite, backend_version,
		                             sealed_bytes, sealed_hash, own_public_share, stored_at)
		VALUES ($1, $2, $3, $4, 'suite', 'backend', $5, $6, $7, $8)`,
		value.AccountID.UUID(), int64(value.KeyEpoch), value.AttemptID.UUID(), value.OwnSeat,
		sealed, artifact.Hash(sealed), fixedBytes(0x71, 33), s.now)
	require.NoError(t, err)
}

// rowsOf counts the rows of the account in the table.
func (s *successorSchema) rowsOf(t *testing.T, table string, accountID ids.AccountID) int {
	t.Helper()

	var rows int
	require.NoError(t, s.owner.QueryRow(t.Context(),
		"SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()+" WHERE account_id = $1",
		accountID.UUID()).Scan(&rows))

	return rows
}

// The migration keeps one try per account, the one of its greatest key
// epoch with its own answer and self-test; a deleted try takes its answer,
// self-test and restored share with it by their cascades. From then on the
// index refuses a second try of an account at any key epoch.
func TestTheMigrationKeepsTheGreatestTryOfEachAccount(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "40")

	schema := newSuccessorSchema(t, testDB)
	twice := ids.AccountID(uuid.Must(uuid.NewV7()))
	once := ids.AccountID(uuid.Must(uuid.NewV7()))
	earlier := schema.try(twice, 3, transfer.RoleKept)
	greatest := schema.try(twice, 5, transfer.RoleKept)
	only := schema.try(once, 2, transfer.RoleKept)
	schema.storedTry(t, earlier)
	kept := schema.storedTry(t, greatest)
	schema.storedTry(t, only)
	schema.restoredShare(t, earlier)
	require.Equal(t, 1, schema.rowsOf(t, "restored_shares", twice))

	testDB.clone.Migrate(t, "up")

	tries := postgres.NewTransferRepo(schema.handle)
	stored, found, err := tries.AccountTry(t.Context(), twice)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, greatest, *stored)
	require.Equal(t, 1, schema.rowsOf(t, "transfer_tries", twice))

	require.Equal(t, 1, schema.rowsOf(t, "transfer_answers", twice),
		"the kept try lost its answer, or an answer of a deleted try outlived it")

	require.Zero(t, schema.rowsOf(t, "restored_shares", twice), "the restored share of a deleted try outlived it")

	_, found, err = postgres.NewSelfTestRepo(schema.handle).SelfTest(t.Context(), kept.AttemptID)
	require.NoError(t, err)
	require.True(t, found, "the kept try lost its self-test")
	require.Equal(t, 1, schema.rowsOf(t, "transfer_self_tests", twice), "a self-test of a deleted try outlived it")

	stored, found, err = tries.AccountTry(t.Context(), once)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, only, *stored)

	for _, second := range []transfer.Try{schema.try(twice, 6, transfer.RoleKept), schema.try(once, 1, transfer.RoleKept)} {
		err = postgres.NewManager(schema.handle).Do(t.Context(), func(ctx context.Context) error {
			_, putErr := tries.PutTry(ctx, second)

			return putErr
		})

		postgresError, ok := errorsAsPg(err)
		require.True(t, ok, "%v", err)
		require.Equal(t, "transfer_tries_one_per_account_key", postgresError.ConstraintName)
	}
}

// The migration deletes the counts whose end has passed and merges the rest
// of an account into one row: the sum of the counts, the earliest end, and
// the greatest key epoch of the merged rows. A single count stays as it was.
func TestTheMigrationMergesSelfTestCountsPerAccount(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "40")

	now := time.Now().UTC().Truncate(time.Microsecond)
	first := uuid.Must(uuid.NewV7())
	second := uuid.Must(uuid.NewV7())
	day := 24 * time.Hour

	for _, count := range []struct {
		account   uuid.UUID
		keyEpoch  int64
		started   int
		expiresAt time.Time
	}{
		{first, 3, 5, now.Add(10 * day)},
		{first, 5, 7, now.Add(20 * day)},
		{first, 6, 9, now.Add(-time.Hour)},
		{second, 2, 1, now.Add(day)},
	} {
		_, err := testDB.owner.Exec(t.Context(), `
			INSERT INTO transfer_self_test_counts (account_id, key_epoch, started, expires_at, updated_at)
			VALUES ($1, $2, $3, $4, $5)`, count.account, count.keyEpoch, count.started, count.expiresAt, now)
		require.NoError(t, err)
	}

	testDB.clone.Migrate(t, "up")

	type merged struct {
		keyEpoch  int64
		started   int
		expiresAt time.Time
	}

	read := func(accountID uuid.UUID) []merged {
		rows, err := testDB.owner.Query(t.Context(), `
			SELECT key_epoch, started, expires_at FROM transfer_self_test_counts WHERE account_id = $1`, accountID)
		require.NoError(t, err)

		defer rows.Close()

		var counts []merged

		for rows.Next() {
			var count merged
			require.NoError(t, rows.Scan(&count.keyEpoch, &count.started, &count.expiresAt))
			count.expiresAt = count.expiresAt.UTC()
			counts = append(counts, count)
		}

		require.NoError(t, rows.Err())

		return counts
	}

	require.Equal(t, []merged{{keyEpoch: 5, started: 12, expiresAt: now.Add(10 * day)}}, read(first))
	require.Equal(t, []merged{{keyEpoch: 2, started: 1, expiresAt: now.Add(day)}}, read(second))
}

// The migration goes down on an empty database to exactly the schema before
// it, and comes back up to exactly the schema it makes.
func TestTheSuccessorAcceptanceMigrationRoundTripsTheSchema(t *testing.T) {
	t.Parallel()

	requireMigrationsRoundTrip(t, 40, 41)
}

// requireSuccessorDownRefuses runs the down in a transaction it rolls back
// and expects it to refuse with the message, leaving every change of the up
// standing; once removal deleted what it refused on, the down runs.
func requireSuccessorDownRefuses(t *testing.T, owner *pgx.Conn, message, removal string) {
	t.Helper()

	down := func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), downSQL(t, "000041_alter_transfer_successor_acceptance"))

		return err
	}

	err := inRollback(t, owner, down)
	require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")
	require.ErrorContains(t, err, message)

	for _, index := range []string{
		"transfer_tries_one_per_account_key", "audit_events_once_fact_idx", "account_acceptances_successor_idx",
	} {
		assertIndexExists(t, owner, index)
	}

	var nullable string
	require.NoError(t, owner.QueryRow(t.Context(), `
		SELECT is_nullable FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'restored_shares' AND column_name = 'attempt_id'`).
		Scan(&nullable))
	require.Equal(t, "YES", nullable, "a refused down changed the schema")

	require.NoError(t, inRollback(t, owner, func(tx pgx.Tx) error {
		_, execErr := tx.Exec(t.Context(), removal)
		require.NoError(t, execErr)

		return down(tx)
	}), "the down without what it refuses on must run")
}

// The down refuses while a share an acceptance attests is stored: the
// earlier schema would drop it with its try, and it exists nowhere else.
func TestTheDownRefusesWhileAnAttestedShareIsStored(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	schema := newSuccessorSchema(t, testDB)
	value := schema.try(ids.AccountID(uuid.Must(uuid.NewV7())), 1, transfer.RoleNew)

	schema.do(t, func(ctx context.Context) error {
		inserted, err := postgres.NewTransferRepo(schema.handle).PutTry(ctx, value)
		require.True(t, inserted)

		return err
	})
	schema.restoredShare(t, value)

	schema.do(t, func(ctx context.Context) error {
		detached, err := postgres.NewTransferRepo(schema.handle).Detach(ctx, value.AccountID, value.AttemptID)
		require.True(t, detached)

		return err
	})

	requireSuccessorDownRefuses(t, schema.owner, "restored shares attested by an acceptance prevent downgrade",
		"DELETE FROM restored_shares")
}

// The down refuses while a try of role new holds a key attestation without a
// restore attestation: the hub holds its bytes, and the earlier check cannot
// hold the row.
func TestTheDownRefusesWhileAHeldShareKeyAttestationIsStored(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	schema := newSuccessorSchema(t, testDB)
	value := schema.try(ids.AccountID(uuid.Must(uuid.NewV7())), 1, transfer.RoleNew)

	schema.do(t, func(ctx context.Context) error {
		tries := postgres.NewTransferRepo(schema.handle)

		inserted, err := tries.PutTry(ctx, value)
		require.True(t, inserted)

		if err != nil {
			return err
		}

		attested, err := tries.AttestKey(ctx, value.AccountID, value.KeyEpoch, value.AttemptID,
			transfer.Signed{Canonical: []byte("key attestation"), IdentitySignature: fixedBytes(0x72, 64)}, schema.now)
		require.True(t, attested)

		return err
	})

	requireSuccessorDownRefuses(t, schema.owner, "key attestations of a held share prevent downgrade",
		"DELETE FROM transfer_tries")
}

// The migration that lets an account switch to a later certificate goes down
// on an empty database to exactly the schema before it, and comes back up to
// exactly the schema it makes.
func TestTheSwitchMigrationRoundTripsTheSchema(t *testing.T) {
	t.Parallel()

	requireMigrationsRoundTrip(t, 41, 42)
}

// The migrations that index an account's newest audit event and drop the
// three objects nothing reads go down on an empty database to exactly the
// schema before them, and come back up to exactly the schema they make.
func TestTheAccountEventIndexMigrationsRoundTripTheSchema(t *testing.T) {
	t.Parallel()

	requireMigrationsRoundTrip(t, 42, 47)
}

// A database at 000042 that holds audit events, with and without an
// account, account epochs and certificates takes 000043 to 000047 with a
// valid index over the events, and goes down to 000042 again with every row
// in place and the two unique constraints and the index back.
func TestTheAccountEventIndexMigrationsKeepStoredRows(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "42")

	now := repositoryTestTime()
	signerID := uuid.New()
	repositoryTestSignerIdentity(t, testDB.owner, signerID, now)

	accounts := make([]uuid.UUID, 0, 2)

	// A vault admits one provisioning account, so each account has its own.
	for index, fill := range []byte{'b', 'c'} {
		accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, now), now)
		require.NoError(t, err)

		accounts = append(accounts, accountID)

		_, err = testDB.owner.Exec(t.Context(), `
			INSERT INTO account_certificates (
				account_id, key_epoch, certificate_bytes, certificate_hash,
				acceptance_bytes, acceptance_hash, created_at, updated_at
			) VALUES ($1, 0, $2, $3, $4, $5, $6, $6)`,
			accountID, []byte("certificate"), hashValue(fill), []byte("acceptance"), hashValue('1'+byte(index)), now)
		require.NoError(t, err)
	}

	previous := ""

	for sequence, accountID := range []*uuid.UUID{nil, &accounts[0], &accounts[1], &accounts[0]} {
		hash := hashValue('d' + byte(sequence))

		var previousHash *string
		if previous != "" {
			previousHash = &previous
		}

		_, err := testDB.owner.Exec(t.Context(), `
			INSERT INTO audit_events (
				event_id, signer_id, account_id, sequence, previous_event_hash, event_type,
				event_payload_hash, canonical_bytes, canonical_hash, identity_signature,
				actor_kind, created_at, updated_at
			) VALUES ($1, $2, $3, $4, $5, 'hub_paired', '', 'canonical', $6, 'signature', 'system', $7, $7)`,
			uuid.New(), signerID, accountID, sequence, previousHash, hash, now)
		require.NoError(t, err)

		previous = hash
	}

	rows := func() string {
		var counted string
		require.NoError(t, testDB.owner.QueryRow(t.Context(), `
			SELECT format('%s events, %s epochs, %s certificates',
				(SELECT count(*) FROM audit_events),
				(SELECT count(*) FROM account_epochs),
				(SELECT count(*) FROM account_certificates))`).Scan(&counted))

		return counted
	}

	stored := rows()
	require.Equal(t, "4 events, 2 epochs, 2 certificates", stored)

	testDB.clone.Migrate(t, "goto", "47")
	require.Equal(t, stored, rows())

	var valid bool
	require.NoError(t, testDB.owner.QueryRow(t.Context(), `
		SELECT indisvalid FROM pg_catalog.pg_index
		WHERE indexrelid = 'public.audit_events_account_sequence_idx'::regclass`).Scan(&valid))
	require.True(t, valid, "the concurrent build left an invalid index")

	testDB.clone.Migrate(t, "goto", "42")
	require.Equal(t, stored, rows())
	assertConstraintExists(t, testDB.owner, "audit_events_canonical_hash_key")
	assertConstraintExists(t, testDB.owner, "account_certificates_hash_key")
	assertIndexExists(t, testDB.owner, "account_epochs_account_fkey_idx")
}

// lifecycleBranches reads transactions_lifecycle_shape_check and splits it
// into its branches by state, each as PostgreSQL renders it.
func lifecycleBranches(t *testing.T, conn *pgx.Conn) map[string]string {
	t.Helper()

	var definition string
	require.NoError(t, conn.QueryRow(t.Context(), `
		SELECT pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint
		WHERE conname = 'transactions_lifecycle_shape_check'`).Scan(&definition))

	parts := strings.Split(definition, "WHEN '")
	branches := make(map[string]string, len(parts)-1)

	for _, part := range parts[1:] {
		state, body, found := strings.Cut(part, "'::text THEN ")
		require.True(t, found, "a branch without a state: %s", part)

		branches[state] = strings.TrimSpace(strings.SplitN(body, "ELSE false", 2)[0])
	}

	return branches
}

// The lifecycle check differs from the earlier one in the failed branch
// alone, by the one shape a closure leaves behind an approval: the manager's
// approved decision with its artifact and time, and no signing attempt.
func TestTheFailedShapeAddsOnlyTheClosureAfterApproval(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	testDB.clone.Migrate(t, "goto", "41")
	earlier := lifecycleBranches(t, testDB.owner)
	testDB.clone.Migrate(t, "up")
	current := lifecycleBranches(t, testDB.owner)

	require.Len(t, current, len(earlier))

	for state, branch := range earlier {
		if state == "failed" {
			continue
		}

		require.Equal(t, branch, current[state], "the %s branch changed", state)
	}

	closure := "((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND " +
		"(octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND " +
		"(decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL))"
	head, found := strings.CutSuffix(earlier["failed"], "))")
	require.True(t, found, "the earlier failed branch does not end its alternatives: %s", earlier["failed"])
	require.Equal(t, head+" OR "+closure+"))", current["failed"])
}

// The down refuses while an account stands on a certificate above key epoch
// zero, and while a transaction is closed after its approval: the earlier
// schema holds neither. Without them it runs, and the account's reference
// to its certificate is checked at once again.
func TestTheSwitchDownRefusesAMovedAccount(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	owner := testDB.owner
	handle := postgres.NewHandle(owner)
	manager := postgres.NewManager(handle)
	accounts := postgres.NewAccountRepo(handle)
	certificates := postgres.NewCertificateRepo(handle)

	parent, value := repositoryTestSeededAccount(t, handle)
	first := certificateAt(value.AccountID, 0)
	require.NoError(t, value.Activate(0, first.CertificateHash, "0xfirst", []byte{0x04, 0x01}, repositoryTestTime()))

	moved := value.Clone()
	manifest := moved.Manifest
	manifest.KeyEpoch = 1
	require.NoError(t, moved.Switch(accountdomain.Projection{
		VaultID: parent.VaultID, Manifest: manifest, PublicKey: []byte{0x04, 0x02}, Address: "0xmoved",
		CertificateHash: certificateAt(value.AccountID, 1).CertificateHash,
	}, repositoryTestTime()))

	approved := repositoryTestTransaction(uuid.Must(uuid.NewV7()), value.AccountID, []byte("approved intent"))
	decided := approved.Clone()
	decided.State = transactiondomain.StateApproved
	decided.Decision = &transactiondomain.StoredDecision{
		Decision: transactiondomain.DecisionApproved, Source: transactiondomain.DecisionSourceManager,
		ArtifactBytes: []byte("approval"), ArtifactHash: hashOf("approval"), DecidedAt: repositoryTestTime(),
	}

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		_, err := certificates.Insert(ctx, first)
		if err != nil {
			return err
		}

		_, err = accounts.UpdateProjection(ctx, value)
		if err != nil {
			return err
		}

		now := repositoryTestTime()
		_, err = postgres.NewEpochRepo(handle).Insert(ctx, &accountdomain.Epoch{
			AccountID: value.AccountID,
			KeyEpoch:  1,
			State:     accountdomain.EpochStateActive,
			CreatedAt: now,
			UpdatedAt: now,
		})
		if err != nil {
			return err
		}

		_, err = certificates.Insert(ctx, certificateAt(value.AccountID, 1))
		if err != nil {
			return err
		}

		affected, err := accounts.Switch(ctx, moved, 0, accountdomain.StateActive)
		require.Equal(t, int64(1), affected)

		if err != nil {
			return err
		}

		transactions := postgres.NewTransactionRepo(handle)

		_, err = transactions.Insert(ctx, approved)
		if err != nil {
			return err
		}

		_, err = transactions.UpdateDecision(ctx, decided)
		if err != nil {
			return err
		}

		closed, err := transactions.FailOfOtherEpochs(ctx, value.AccountID, 1,
			transactiondomain.ReasonKeyEpochChanged, repositoryTestTime())
		require.Equal(t, int64(1), closed)

		return err
	}))

	down := func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), downSQL(t, "000042_alter_accounts_account_switch"))

		return err
	}
	// The account goes back to its certificate at key epoch zero. Its
	// deferred references are checked at once, as at a commit, so that the
	// down's ALTER TABLE meets no pending check.
	moveBack := func(tx pgx.Tx) {
		_, err := tx.Exec(t.Context(), `UPDATE accounts SET key_epoch = 0, active_certificate_hash = $2
			WHERE account_id = $1`, value.AccountID.UUID(), first.CertificateHash)
		require.NoError(t, err)

		_, err = tx.Exec(t.Context(), `SET CONSTRAINTS ALL IMMEDIATE`)
		require.NoError(t, err)
	}
	reopen := func(tx pgx.Tx) {
		_, err := tx.Exec(t.Context(), `DELETE FROM transactions WHERE state = 'failed'`)
		require.NoError(t, err)
	}
	deferrable := func(conn interface {
		QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	},
	) bool {
		var deferred bool
		require.NoError(t, conn.QueryRow(t.Context(), `
			SELECT condeferrable FROM pg_catalog.pg_constraint
			WHERE conname = 'accounts_active_certificate_fkey'`).Scan(&deferred))

		return deferred
	}

	err := inRollback(t, owner, down)
	require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")
	require.ErrorContains(t, err, "accounts moved to a later certificate prevent downgrade")

	err = inRollback(t, owner, func(tx pgx.Tx) error {
		moveBack(tx)

		return down(tx)
	})
	require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")
	require.ErrorContains(t, err, "transactions closed for a key epoch change prevent downgrade")
	require.True(t, deferrable(owner), "a refused down changed the schema")
	assertIndexExists(t, owner, "transactions_switch_closure_idx")

	require.NoError(t, inRollback(t, owner, func(tx pgx.Tx) error {
		moveBack(tx)
		reopen(tx)

		downErr := down(tx)
		require.NoError(t, downErr, "the down without what it refuses on must run")
		require.False(t, deferrable(tx), "the reference to the certificate is still deferred")

		return downErr
	}))
}
