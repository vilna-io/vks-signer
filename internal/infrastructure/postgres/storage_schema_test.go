package postgres_test

import (
	"bytes"
	"context"
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// storageTable is the exact shape of one table of an account's storage: its
// columns with their types and whether they take a null, its CHECKs and its
// indexes, the primary key and the unique constraints among them.
type storageTable struct {
	columns []string
	checks  []string
	indexes []string
}

// accountStorage is the shape of the tables that hold an account's shares,
// certificates, counts and runs.
func accountStorage() map[string]storageTable {
	return map[string]storageTable{
		"key_material": {
			columns: []string{
				"account_id uuid NO", "key_epoch bigint NO", "state text NO", "attempt_id uuid NO",
				"sealed_bytes bytea NO", "sealed_hash text NO", "public_key bytea NO", "own_public_share bytea NO",
				"suite text NO", "created_at timestamp with time zone NO", "updated_at timestamp with time zone NO",
			},
			checks: []string{
				"key_material_own_public_share_check", "key_material_public_key_check",
				"key_material_sealed_bytes_check", "key_material_sealed_hash_check", "key_material_state_check",
				"key_material_suite_check",
			},
			indexes: []string{
				"key_material_one_active_per_account_key", "key_material_one_pending_per_account_key",
				"key_material_pkey",
			},
		},
		"account_certificates": {
			columns: []string{
				"account_id uuid NO", "key_epoch bigint NO", "vault_id uuid NO", "vault_hash text NO",
				"certificate_hash text NO", "certificate_file bytea YES", "acceptance_bytes bytea YES",
				"acceptance_hash text YES", "stored_canonical bytea YES", "stored_signature bytea YES",
				"accepted_at timestamp with time zone YES", "stored_at timestamp with time zone YES",
			},
			checks: []string{
				"account_certificates_acceptance_bytes_check", "account_certificates_acceptance_hash_check",
				"account_certificates_acceptance_shape_check", "account_certificates_certificate_file_check",
				"account_certificates_certificate_hash_check", "account_certificates_file_shape_check",
				"account_certificates_key_epoch_check", "account_certificates_stored_canonical_check",
				"account_certificates_stored_shape_check", "account_certificates_stored_signature_check",
				"account_certificates_vault_hash_check",
			},
			indexes: []string{
				"account_certificates_certificate_hash_key", "account_certificates_identity_key",
				"account_certificates_pkey",
			},
		},
		"account_counts": {
			columns: []string{
				"account_id uuid NO", "runs integer NO", "runs_expire_at timestamp with time zone NO",
				"self_tests integer NO", "self_tests_expire_at timestamp with time zone NO",
				"acceptances integer NO", "acceptances_expire_at timestamp with time zone NO",
				"updated_at timestamp with time zone NO",
			},
			checks: []string{
				"account_counts_acceptances_check", "account_counts_runs_check", "account_counts_self_tests_check",
			},
			indexes: []string{"account_counts_pkey"},
		},
		"ceremony_attempts": {
			columns: []string{
				"attempt_id uuid NO", "account_id uuid NO", "key_epoch bigint NO", "kind text NO", "state text NO",
				"request_bytes bytea NO", "request_hash text NO", "response_bytes bytea YES",
				"response_hash text YES", "error_code text YES", "error_detail text YES",
				"expires_at timestamp with time zone NO", "started_at timestamp with time zone YES",
				"ended_at timestamp with time zone YES", "created_at timestamp with time zone NO",
				"updated_at timestamp with time zone NO",
			},
			checks: []string{
				"ceremony_attempts_key_epoch_check", "ceremony_attempts_kind_check",
				"ceremony_attempts_lifecycle_shape_check", "ceremony_attempts_request_bytes_check",
				"ceremony_attempts_request_hash_check", "ceremony_attempts_response_hash_check",
				"ceremony_attempts_state_check",
			},
			indexes: []string{
				"ceremony_attempts_adoption_identity_key", "ceremony_attempts_due_idx",
				"ceremony_attempts_epoch_identity_fkey_idx", "ceremony_attempts_one_live_change_per_account_key",
				"ceremony_attempts_one_live_per_epoch_kind", "ceremony_attempts_pkey",
			},
		},
	}
}

// assertAccountStorageShape holds the tables of an account's storage to
// exactly the columns, CHECKs and indexes accountStorage lists, in column
// order.
func assertAccountStorageShape(t *testing.T, conn *pgx.Conn) {
	t.Helper()

	for table, want := range accountStorage() {
		rows, err := conn.Query(t.Context(), `
			SELECT column_name || ' ' || data_type || ' ' || is_nullable
			FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1
			ORDER BY ordinal_position`, table)
		require.NoError(t, err)

		columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		require.Equal(t, want.columns, columns, "the columns of %s", table)

		rows, err = conn.Query(t.Context(), `
			SELECT conname::text
			FROM pg_catalog.pg_constraint
			WHERE conrelid = ('public.' || $1)::regclass AND contype = 'c'
			ORDER BY conname`, table)
		require.NoError(t, err)

		checks, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		require.Equal(t, want.checks, checks, "the CHECKs of %s", table)

		rows, err = conn.Query(t.Context(), `
			SELECT indexname::text
			FROM pg_catalog.pg_indexes
			WHERE schemaname = 'public' AND tablename = $1
			ORDER BY indexname`, table)
		require.NoError(t, err)

		indexes, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		require.Equal(t, want.indexes, indexes, "the indexes of %s", table)
	}
}

// provisioningIn inserts an account of the vault at the key epoch, in state
// provisioning, with its epoch row, in the caller's transaction.
func provisioningIn(t *testing.T, tx pgx.Tx, vaultID uuid.UUID, keyEpoch int64) error {
	t.Helper()

	_, err := insertAccountInTx(t, tx, vaultID, keyEpoch, time.Date(2026, time.December, 31, 12, 0, 0, 0, time.UTC))

	return err
}

// A holder new to many accounts of one vault holds each of them provisioning
// above key epoch zero, beside the vault's one key generation.
func TestManyAccountsOfOneVaultMayBeProvisioningAboveKeyEpochZero(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	vaultID := freshVault(t, testDB.owner, time.Now().UTC())

	require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		for _, keyEpoch := range []int64{0, 1, 1, 3} {
			err := provisioningIn(t, tx, vaultID, keyEpoch)
			if err != nil {
				return err
			}
		}

		return nil
	}))
}

// A vault runs one key generation at a time: a second account of the vault
// provisioning at key epoch zero is refused while the first is, and admitted
// once the first finished.
func TestOneKeyGenerationPerVault(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	vaultID := freshVault(t, testDB.owner, time.Now().UTC())

	err := inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		require.NoError(t, provisioningIn(t, tx, vaultID, 0))

		return provisioningIn(t, tx, vaultID, 0)
	})
	require.Equal(t, "23505", postgresCode(t, err), "a second key generation of the vault was stored")

	require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		require.NoError(t, provisioningIn(t, tx, vaultID, 0))

		_, updateErr := tx.Exec(t.Context(),
			`UPDATE accounts SET state = 'failed', failure_code = 'closed' WHERE vault_id = $1`, vaultID)
		require.NoError(t, updateErr)

		return provisioningIn(t, tx, vaultID, 0)
	}), "a finished key generation still held its vault")
}

// shareAt inserts the account's share at the key epoch in the state, with the
// epoch row it stands on, in the caller's transaction.
func shareAt(t *testing.T, tx pgx.Tx, accountID uuid.UUID, keyEpoch int64, state string) error {
	t.Helper()

	now := time.Now().UTC()

	if keyEpoch != 0 {
		_, err := tx.Exec(t.Context(), `
			INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
			VALUES ($1, $2, 'preparing', $3, $3)`, accountID, keyEpoch, now)
		if err != nil {
			return err
		}
	}

	_, err := tx.Exec(t.Context(), `
		INSERT INTO key_material (
			account_id, key_epoch, state, attempt_id, sealed_bytes, sealed_hash, public_key,
			own_public_share, suite, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'cb-mpc/ecdsa-mp-ac/v1', $9, $9)`,
		accountID, keyEpoch, state, uuid.Must(uuid.NewV7()), []byte("sealed share"), hashValue('e'),
		make([]byte, 65), []byte{0x02, 0x01}, now)

	return err
}

// An account holds at most one pending share and one active share, and any
// number of accepted shares beside them.
func TestOnePendingShareAndOneActiveSharePerAccount(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, time.Now().UTC()), time.Now().UTC())
	require.NoError(t, err)

	require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		for keyEpoch, state := range []string{"active", "accepted", "accepted", "pending", "quarantined"} {
			shareErr := shareAt(t, tx, accountID, int64(keyEpoch), state)
			if shareErr != nil {
				return shareErr
			}
		}

		return nil
	}))

	for _, state := range []string{"pending", "active"} {
		err = inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			require.NoError(t, shareAt(t, tx, accountID, 0, state))

			return shareAt(t, tx, accountID, 1, state)
		})
		require.Equal(t, "23505", postgresCode(t, err), "a second %s share of the account was stored", state)
	}
}

// insertCertificateRow inserts a certificate row of the account through the
// owner, with the columns given beside the identity columns.
func insertCertificateRow(
	t *testing.T, tx pgx.Tx, accountID uuid.UUID, keyEpoch int64, hash string, columns map[string]any,
) error {
	t.Helper()

	names := make([]string, 0, 5+len(columns))
	names = append(names, "account_id", "key_epoch", "vault_id", "vault_hash", "certificate_hash")
	values := make([]string, 0, 5+len(columns))
	values = append(values, "$1", "$2", "(SELECT vault_id FROM accounts WHERE account_id = $1)", "$3", "$4")
	arguments := make([]any, 0, 4+len(columns))
	arguments = append(arguments, accountID, keyEpoch, hashValue('c'), hash)

	for name, value := range columns {
		arguments = append(arguments, value)
		names = append(names, name)
		values = append(values, "$"+strconv.Itoa(len(arguments)))
	}

	_, err := tx.Exec(t.Context(), "INSERT INTO account_certificates ("+strings.Join(names, ", ")+
		") VALUES ("+strings.Join(values, ", ")+")", arguments...)

	return err
}

// The node states it stored a final only beside the final's file, and a
// stored statement is the 134 bytes of its canonical form and a 64-byte
// signature, set together.
func TestAStoredStatementNeedsTheFinalFile(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, time.Now().UTC()), time.Now().UTC())
	require.NoError(t, err)

	now := time.Now().UTC()
	statement := map[string]any{"stored_canonical": make([]byte, 134), "stored_signature": make([]byte, 64)}
	final := map[string]any{"certificate_file": []byte("file"), "stored_at": now}

	for name, columns := range map[string]map[string]any{
		"a statement without the file": statement,
		"a canonical form without a signature": {"certificate_file": []byte("file"), "stored_at": now,
			"stored_canonical": make([]byte, 134)},
		"a short canonical form": {"certificate_file": []byte("file"), "stored_at": now,
			"stored_canonical": make([]byte, 133), "stored_signature": make([]byte, 64)},
		"a file without its time": {"certificate_file": []byte("file")},
	} {
		err = inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			return insertCertificateRow(t, tx, accountID, 0, hashValue('1'), columns)
		})
		require.Equal(t, "23514", postgresCode(t, err), "%s was stored", name)
	}

	require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		withStatement := maps.Clone(final)
		maps.Copy(withStatement, statement)

		return insertCertificateRow(t, tx, accountID, 0, hashValue('1'), withStatement)
	}), "a final with its statement was refused")
}

// A stored statement is held to its size by its own checks: a signature of
// another length than 64 bytes by the signature's, a canonical form of
// another length than 134 bytes by the canonical form's.
func TestAStoredStatementIsHeldToItsSize(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, time.Now().UTC()), time.Now().UTC())
	require.NoError(t, err)

	now := time.Now().UTC()
	statement := func(canonical, signature int) map[string]any {
		return map[string]any{
			"certificate_file": []byte("file"), "stored_at": now,
			"stored_canonical": make([]byte, canonical), "stored_signature": make([]byte, signature),
		}
	}

	for name, tc := range map[string]struct {
		columns    map[string]any
		constraint string
	}{
		"a short signature": {statement(134, 63), "account_certificates_stored_signature_check"},
		"a long signature":  {statement(134, 65), "account_certificates_stored_signature_check"},
		"a short canonical": {statement(133, 64), "account_certificates_stored_canonical_check"},
		"a long canonical":  {statement(135, 64), "account_certificates_stored_canonical_check"},
	} {
		err = inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			return insertCertificateRow(t, tx, accountID, 0, hashValue('1'), tc.columns)
		})

		var postgresError *pgconn.PgError
		require.ErrorAs(t, err, &postgresError, "%s was stored", name)
		require.Equal(t, "23514", postgresError.Code, "%s", name)
		require.Equal(t, tc.constraint, postgresError.ConstraintName, "%s", name)
	}

	require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		return insertCertificateRow(t, tx, accountID, 0, hashValue('1'), statement(134, 64))
	}), "a statement of its size was refused")
}

// The node's acceptance is stored whole or not at all: its bytes, their hash
// and the instant it was signed are set together, and a row with any of them
// alone is refused by the acceptance's shape.
func TestAnAcceptanceIsStoredWithItsHashAndInstant(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, time.Now().UTC()), time.Now().UTC())
	require.NoError(t, err)

	now := time.Now().UTC()
	whole := map[string]any{
		"acceptance_bytes": []byte("acceptance"), "acceptance_hash": hashValue('a'), "accepted_at": now,
	}

	for name, columns := range map[string]map[string]any{
		"the bytes alone":              {"acceptance_bytes": []byte("acceptance")},
		"the hash alone":               {"acceptance_hash": hashValue('a')},
		"the instant alone":            {"accepted_at": now},
		"the bytes without an instant": {"acceptance_bytes": []byte("acceptance"), "acceptance_hash": hashValue('a')},
		"the bytes without a hash":     {"acceptance_bytes": []byte("acceptance"), "accepted_at": now},
	} {
		err = inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			return insertCertificateRow(t, tx, accountID, 1, hashValue('1'), columns)
		})

		var postgresError *pgconn.PgError
		require.ErrorAs(t, err, &postgresError, "%s was stored", name)
		require.Equal(t, "23514", postgresError.Code, "%s", name)
		require.Equal(t, "account_certificates_acceptance_shape_check", postgresError.ConstraintName, "%s", name)
	}

	require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		return insertCertificateRow(t, tx, accountID, 1, hashValue('1'), whole)
	}), "a whole acceptance was refused")
}

// changeRun inserts a pending change run of the account at the key epoch in
// the caller's transaction.
func changeRun(t *testing.T, tx pgx.Tx, accountID uuid.UUID, keyEpoch int64) error {
	t.Helper()

	now := time.Now().UTC()
	_, err := tx.Exec(t.Context(), `
		INSERT INTO ceremony_attempts (
			attempt_id, account_id, key_epoch, kind, state, request_bytes, request_hash,
			expires_at, created_at, updated_at
		) VALUES ($1, $2, $3, 'change', 'pending', $4, $5, $6, $7, $7)`,
		uuid.Must(uuid.NewV7()), accountID, keyEpoch, []byte("change request"), hashValue('a'),
		now.Add(time.Hour), now)

	return err
}

// An account runs one change of access at a time, whatever key epoch each
// run names; an ended run leaves room for the next.
func TestOneLiveChangeRunPerAccount(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	accountID, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, time.Now().UTC()), time.Now().UTC())
	require.NoError(t, err)

	require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		_, epochErr := tx.Exec(t.Context(), `
			INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
			VALUES ($1, 1, 'preparing', now(), now()), ($1, 2, 'preparing', now(), now())`, accountID)
		require.NoError(t, epochErr)
		require.NoError(t, changeRun(t, tx, accountID, 1))

		live := changeRun(t, tx, accountID, 2)
		require.Equal(t, "23505", postgresCode(t, live), "a second live change run of the account was stored")

		return nil
	}))

	require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
		_, epochErr := tx.Exec(t.Context(), `
			INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
			VALUES ($1, 1, 'preparing', now(), now())`, accountID)
		require.NoError(t, epochErr)
		require.NoError(t, changeRun(t, tx, accountID, 1))

		_, endErr := tx.Exec(t.Context(), `
			UPDATE ceremony_attempts
			SET state = 'expired', error_code = 'deadline_passed', ended_at = now()
			WHERE account_id = $1`, accountID)
		require.NoError(t, endErr)

		return changeRun(t, tx, accountID, 1)
	}), "an ended change run held the account")
}

// A certificate hash names one row: the same certificate is not stored under
// another account or key epoch.
func TestACertificateHashIsStoredOnce(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	first, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, time.Now().UTC()), time.Now().UTC())
	require.NoError(t, err)
	second, err := insertAccount(t, testDB.owner, freshVault(t, testDB.owner, time.Now().UTC()), time.Now().UTC())
	require.NoError(t, err)

	hash := hashOf("one certificate " + first.String())
	file := map[string]any{"certificate_file": []byte("file"), "stored_at": time.Now().UTC()}

	for name, other := range map[string]func(tx pgx.Tx) error{
		"another key epoch": func(tx pgx.Tx) error { return insertCertificateRow(t, tx, first, 1, hash, file) },
		"another account":   func(tx pgx.Tx) error { return insertCertificateRow(t, tx, second, 0, hash, file) },
	} {
		err = inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			require.NoError(t, insertCertificateRow(t, tx, first, 0, hash, file))

			return other(tx)
		})
		require.Equal(t, "23505", postgresCode(t, err), "the certificate was stored again under %s", name)
	}
}

// keyShareStore is an account of its own vault on the shared database, with
// the signer process's repositories over a connection of its role.
type keyShareStore struct {
	shares       *postgres.KeyShareRepo
	certificates *postgres.CertificateRepo
	counts       *postgres.CountRepo
	epochs       *postgres.EpochRepo
	unit         *postgres.Manager
	value        *account.Account
}

func newKeyShareStore(t *testing.T) *keyShareStore {
	t.Helper()

	testDB := newTestDatabaseOnShared(t)
	_, value := repositoryTestSeededAccount(t, postgres.NewHandle(testDB.owner))
	signer := postgres.NewHandle(connectAsRole(t, testDB, signerRole))

	return &keyShareStore{
		shares: postgres.NewKeyShareRepo(signer), certificates: postgres.NewCertificateRepo(signer),
		counts: postgres.NewCountRepo(signer), epochs: postgres.NewEpochRepo(signer),
		unit: postgres.NewManager(signer), value: value,
	}
}

func (s *keyShareStore) do(t *testing.T, fn func(ctx context.Context) error) {
	t.Helper()

	require.NoError(t, s.unit.Do(t.Context(), fn))
}

// storeShares stores the account's shares at key epochs 0 to 3 in the
// states, each with sealed bytes of its own, through the signer process.
func (s *keyShareStore) storeShares(t *testing.T, states ...account.MaterialState) {
	t.Helper()

	s.do(t, func(ctx context.Context) error {
		for keyEpoch, state := range states {
			if keyEpoch > 0 {
				inserted, err := s.epochs.Insert(ctx, &account.Epoch{
					AccountID: s.value.AccountID, KeyEpoch: int64(keyEpoch), State: account.EpochStatePreparing,
					CreatedAt: repositoryTestTime(), UpdatedAt: repositoryTestTime(),
				})
				require.NoError(t, err)
				require.True(t, inserted)
			}

			share := repositoryTestMaterial(s.value, int64(keyEpoch), []byte{byte(keyEpoch), 0x5e}, byte('0'+keyEpoch))
			share.State = state

			inserted, err := s.shares.Insert(ctx, share)
			if err != nil {
				return err
			}

			require.True(t, inserted)
		}

		return nil
	})
}

// heldEpochs lists the key epochs the account holds a share at, in order.
func (s *keyShareStore) heldEpochs(t *testing.T) []int64 {
	t.Helper()

	var held []int64

	for keyEpoch := range int64(4) {
		_, found, err := s.shares.Get(t.Context(), s.value.AccountID, keyEpoch)
		require.NoError(t, err)

		if found {
			held = append(held, keyEpoch)
		}
	}

	return held
}

// A share is erased by deleting its row: the pending share alone by its
// state, every share below a key epoch whatever its state; the shares left
// keep their bytes.
func TestKeySharesAreErasedByDeletingTheirRows(t *testing.T) {
	t.Parallel()

	store := newKeyShareStore(t)
	store.storeShares(t,
		account.MaterialStateActive, account.MaterialStateAccepted, account.MaterialStateAccepted,
		account.MaterialStatePending)

	var erased int64

	store.do(t, func(ctx context.Context) error {
		var err error
		erased, err = store.shares.DeletePending(ctx, store.value.AccountID)

		return err
	})
	require.Equal(t, int64(1), erased)
	require.Equal(t, []int64{0, 1, 2}, store.heldEpochs(t))

	store.do(t, func(ctx context.Context) error {
		var err error
		erased, err = store.shares.DeleteBelow(ctx, store.value.AccountID, 2)

		return err
	})
	require.Equal(t, int64(2), erased)
	require.Equal(t, []int64{2}, store.heldEpochs(t))

	kept, found, err := store.shares.Get(t.Context(), store.value.AccountID, 2)
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, bytes.Equal([]byte{2, 0x5e}, kept.SealedBytes), "the share left lost its bytes")

	var moved int64

	store.do(t, func(ctx context.Context) error {
		moved, err = store.shares.SetState(
			ctx,
			store.value.AccountID,
			2,
			account.MaterialStateActive,
			repositoryTestTime(),
		)

		return err
	})
	require.Equal(t, int64(1), moved)
}

// The switch retires every epoch below its key epoch that has not ended,
// the active one and the ones of runs the account never switched to alike;
// a failed epoch keeps its end and its code, and the epochs at and above the
// key epoch are left as they are.
func TestTheEpochsBelowASwitchAreRetiredAndEndedOnesKeepTheirEnd(t *testing.T) {
	t.Parallel()

	store := newKeyShareStore(t)
	states := []account.EpochState{
		account.EpochStatePreparing, account.EpochStateFailed, account.EpochStateAttested,
		account.EpochStatePreparing,
	}

	store.do(t, func(ctx context.Context) error {
		for index, state := range states {
			epoch := &account.Epoch{
				AccountID: store.value.AccountID, KeyEpoch: int64(index + 1), State: state,
				CreatedAt: repositoryTestTime(), UpdatedAt: repositoryTestTime(),
			}
			if state == account.EpochStateFailed {
				epoch.State = account.EpochStatePreparing
			}

			inserted, err := store.epochs.Insert(ctx, epoch)
			require.NoError(t, err)
			require.True(t, inserted)

			if state == account.EpochStateFailed {
				epoch.State, epoch.FailureCode = state, null.From("closed")

				moved, err := store.epochs.UpdateState(ctx, epoch)
				require.NoError(t, err)
				require.Equal(t, int64(1), moved)
			}
		}

		return nil
	})

	var retired int64

	store.do(t, func(ctx context.Context) error {
		var err error
		retired, err = store.epochs.RetireBelow(ctx, store.value.AccountID, 3, repositoryTestTime())

		return err
	})
	require.Equal(t, int64(2), retired)

	epochs, err := store.epochs.ListByAccountID(t.Context(), store.value.AccountID)
	require.NoError(t, err)

	held := map[int64]account.EpochState{}
	for _, epoch := range epochs {
		held[epoch.KeyEpoch] = epoch.State
	}

	require.Equal(t, map[int64]account.EpochState{
		0: account.EpochStateRetired, 1: account.EpochStateRetired, 2: account.EpochStateFailed,
		3: account.EpochStateAttested, 4: account.EpochStatePreparing,
	}, held)
}

// A final is stored on the row of the node's acceptance of it, keeping the
// acceptance, or as a row of its own; a second final at the key epoch, or
// another certificate there, changes nothing. The floor is the greatest key
// epoch the node accepted, and the latest final the one of the greatest key
// epoch holding a file.
func TestAFinalIsStoredOnItsRowOnce(t *testing.T) {
	t.Parallel()

	store := newKeyShareStore(t)
	accepted := repositoryTestCertificate(store.value, 0, 'a')
	final := repositoryTestCertificate(store.value, 0, 'a')
	final.Acceptance = nil
	final.File = []byte("the final file")
	final.Stored = &account.SignedArtifact{Canonical: make([]byte, 134), Signature: make([]byte, 64)}
	final.StoredAt = repositoryTestTime()
	unaccepted := repositoryTestCertificate(store.value, 2, 'b')
	unaccepted.Acceptance = nil
	unaccepted.File = []byte("a final the node holds no seat in")
	unaccepted.StoredAt = repositoryTestTime()

	put := func(write func(ctx context.Context, row *account.CertificateRow) (bool, error), row *account.CertificateRow) bool {
		var stored bool

		store.do(t, func(ctx context.Context) error {
			var err error
			stored, err = write(ctx, row)

			return err
		})

		return stored
	}

	_, found, err := store.certificates.GreatestAccepted(t.Context(), store.value.AccountID)
	require.NoError(t, err)
	require.False(t, found, "a floor without an acceptance")

	require.True(t, put(store.certificates.PutAcceptance, accepted))
	require.True(t, put(store.certificates.PutFinal, final), "the final was not set on the row of its acceptance")
	require.False(t, put(store.certificates.PutFinal, final), "a second final was stored")

	other := repositoryTestCertificate(store.value, 0, 'c')
	other.Acceptance = nil
	other.File = []byte("another file")
	other.StoredAt = repositoryTestTime()
	require.False(t, put(store.certificates.PutFinal, other), "another certificate replaced the stored one")

	require.True(t, put(store.certificates.PutFinal, unaccepted), "a final was not stored as a row of its own")

	row, found, err := store.certificates.Get(t.Context(), store.value.AccountID, 0)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, accepted.Acceptance, row.Acceptance, "the final lost the acceptance")
	require.Equal(t, final.File, row.File)
	require.Equal(t, final.Stored, row.Stored)

	byHash, found, err := store.certificates.ByHash(t.Context(), unaccepted.CertificateHash)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, int64(2), byHash.KeyEpoch)
	require.Nil(t, byHash.Acceptance)

	floor, found, err := store.certificates.GreatestAccepted(t.Context(), store.value.AccountID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, uint64(0), floor, "a final without an acceptance raised the floor")

	latest, found, err := store.certificates.LatestFinal(t.Context(), store.value.AccountID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, unaccepted.CertificateHash, latest.CertificateHash)
}

// A count takes one more up to its limit within its window, then nothing;
// past its end it starts again at one with the new end. The three counts of
// an account are kept apart.
func TestACountTakesUpToItsLimitWithinItsWindow(t *testing.T) {
	t.Parallel()

	store := newKeyShareStore(t)
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))
	now := repositoryTestTime()
	end := now.Add(time.Hour)

	take := func(at time.Time) bool {
		var taken bool

		store.do(t, func(ctx context.Context) error {
			var err error
			taken, err = store.counts.TakeRun(ctx, accountID, 2, at.Add(time.Hour), at)

			return err
		})

		return taken
	}

	require.True(t, take(now))
	require.True(t, take(now.Add(time.Minute)))
	require.False(t, take(now.Add(2*time.Minute)), "a count past its limit was taken")

	store.do(t, func(ctx context.Context) error {
		taken, err := store.counts.TakeAcceptance(ctx, accountID, 1, end, now)
		require.True(t, taken, "the acceptance count shares the run count's limit")

		return err
	})

	counts, err := store.counts.Get(t.Context(), accountID, now.Add(3*time.Minute))
	require.NoError(t, err)
	require.Equal(t, account.Counts{Runs: 2, SelfTests: 0, Acceptances: 1}, counts)

	require.True(t, take(end), "a count past its end did not start again")

	counts, err = store.counts.Get(t.Context(), accountID, end.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, account.Counts{Runs: 1, SelfTests: 0, Acceptances: 0}, counts)
}

// certificateUnder is a certificate row of a fresh account under the vault,
// with the node's acceptance and a final file on it.
func certificateUnder(vaultID ids.VaultID, now time.Time) *account.CertificateRow {
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))

	return &account.CertificateRow{
		AccountID: accountID, VaultID: vaultID, VaultHash: hashOf("version of " + accountID.String()),
		CertificateHash: hashOf("certificate of " + accountID.String()), File: []byte("final file"),
		Acceptance: &account.SignedBytes{Bytes: []byte("acceptance"), Hash: hashOf("acceptance")},
		AcceptedAt: now, StoredAt: now,
	}
}

// A certificate row needs no account row, only a vault the node stores that
// is not joining: both inserts refuse a joining vault and a vault the node
// does not know, so a joining vault the managers did not decide on holds no
// certificate row that would stop its deletion.
func TestACertificateIsStoredOnlyUnderAKnownVaultThatIsNotJoining(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	certificates := postgres.NewCertificateRepo(store.worker)
	accounts := postgres.NewAccountRepo(store.worker)

	put := func(write func(ctx context.Context, row *account.CertificateRow) (bool, error),
		row *account.CertificateRow,
	) bool {
		var stored bool

		require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
			var err error
			stored, err = write(ctx, row)

			return err
		}))

		return stored
	}

	accepted := certificateUnder(store.acceptedVault(t).VaultID, store.now)
	require.True(t, put(certificates.PutAcceptance, accepted), "an accepted vault took no acceptance")

	_, found, err := accounts.GetByAccountID(t.Context(), accepted.AccountID)
	require.NoError(t, err)
	require.False(t, found, "the certificate row needed an account row")

	for name, vaultID := range map[string]ids.VaultID{
		"a joining vault":        store.joiningVault(t, store.now).VaultID,
		"a vault the node lacks": ids.VaultID(uuid.Must(uuid.NewV7())),
	} {
		for kind, write := range map[string]func(ctx context.Context, row *account.CertificateRow) (bool, error){
			"acceptance": certificates.PutAcceptance,
			"final":      certificates.PutFinal,
		} {
			row := certificateUnder(vaultID, store.now)
			require.False(t, put(write, row), "%s took an %s", name, kind)

			_, found, err := certificates.Get(t.Context(), row.AccountID, 0)
			require.NoError(t, err)
			require.False(t, found, "%s holds a row of an %s", name, kind)
		}
	}
}

// The certificate row refuses what its checks do not admit, each case for
// one reason and by the check's own name; an acceptance of exactly the bound
// is stored.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one connection.
func TestTheCertificateRowShapeIsEnforced(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	vaultID := store.acceptedVault(t).VaultID
	valid := hashOf("certificate")
	unprefixed := strings.Repeat("f", len(valid))
	short := valid[:len(valid)-1]

	insert := func(keyEpoch int64, vaultHash, certificateHash string, file, acceptance []byte, acceptanceHash string,
	) error {
		_, err := store.owner.Exec(t.Context(), `
			INSERT INTO account_certificates (
				account_id, key_epoch, vault_id, vault_hash, certificate_hash, certificate_file, stored_at,
				acceptance_bytes, acceptance_hash, accepted_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $7)`,
			uuid.Must(uuid.NewV7()), keyEpoch, vaultID.UUID(), vaultHash, certificateHash, file, store.now,
			acceptance, acceptanceHash)

		return err
	}

	file, acceptance := []byte("file"), []byte("acceptance")
	over := bytes.Repeat([]byte{0x61}, account.MaxAcceptanceBytes+1)

	for _, tc := range []struct {
		name, constraint string
		err              func() error
	}{
		{"a negative key epoch", "account_certificates_key_epoch_check", func() error {
			return insert(-1, valid, hashOf("a"), file, acceptance, valid)
		}},
		{"a vault hash without its prefix", "account_certificates_vault_hash_check", func() error {
			return insert(0, unprefixed, hashOf("b"), file, acceptance, valid)
		}},
		{"a certificate hash of another length", "account_certificates_certificate_hash_check", func() error {
			return insert(0, valid, short, file, acceptance, valid)
		}},
		{"an acceptance hash without its prefix", "account_certificates_acceptance_hash_check", func() error {
			return insert(0, valid, hashOf("c"), file, acceptance, unprefixed)
		}},
		{"no acceptance bytes", "account_certificates_acceptance_bytes_check", func() error {
			return insert(0, valid, hashOf("d"), file, []byte{}, valid)
		}},
		{"acceptance bytes over the bound", "account_certificates_acceptance_bytes_check", func() error {
			return insert(0, valid, hashOf("e"), file, over, valid)
		}},
		{"an empty certificate file", "account_certificates_certificate_file_check", func() error {
			return insert(0, valid, hashOf("f"), []byte{}, acceptance, valid)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var postgresError *pgconn.PgError
			require.ErrorAs(t, tc.err(), &postgresError)
			require.Equal(t, "23514", postgresError.Code)
			require.Equal(t, tc.constraint, postgresError.ConstraintName)
		})
	}

	largest := bytes.Repeat([]byte{0x61}, account.MaxAcceptanceBytes)
	require.NoError(t, insert(0, valid, hashOf("the largest acceptance"), file, largest, valid),
		"an acceptance of the bound was refused")
}

// The admission's read of whether the node holds a certificate of an
// account: false for an account id it stores nothing of, true once a row of
// it is stored, whatever the account row.
func TestTheNodeHoldsACertificateOfAnAccountOnceARowIsStored(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabaseOnShared(t))
	accounts := postgres.NewAccountRepo(store.worker)
	row := certificateUnder(store.acceptedVault(t).VaultID, store.now)

	held, err := accounts.HasCertificate(t.Context(), row.AccountID)
	require.NoError(t, err)
	require.False(t, held, "an account with no row is held")

	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		stored, putErr := postgres.NewCertificateRepo(store.worker).PutAcceptance(ctx, row)
		require.True(t, stored)

		return putErr
	}))

	held, err = accounts.HasCertificate(t.Context(), row.AccountID)
	require.NoError(t, err)
	require.True(t, held, "a stored certificate row is not held")

	held, err = accounts.HasCertificate(t.Context(), ids.AccountID(uuid.Must(uuid.NewV7())))
	require.NoError(t, err)
	require.False(t, held, "another account is held")
}
