package postgres_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// transferStore is the version store with the transfer repository of each
// runtime role.
type transferStore struct {
	*versionStore

	tries    *postgres.TransferRepo
	apiTries *postgres.TransferRepo
	vault    *vault.Vault
}

func newTransferStore(t *testing.T) *transferStore {
	t.Helper()

	store := newVersionStore(t)

	return &transferStore{
		versionStore: store,
		tries:        postgres.NewTransferRepo(store.worker),
		apiTries:     postgres.NewTransferRepo(store.api),
		vault:        store.acceptedVault(t),
	}
}

// try is one try of the account at the key epoch under the store's vault,
// its manifest standing in as bytes the repository does not read.
func (s *transferStore) try(accountID ids.AccountID, keyEpoch uint64, label string, role transfer.Role) transfer.Try {
	return transfer.Try{
		AccountID: accountID, KeyEpoch: keyEpoch, VaultID: s.vault.VaultID,
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), Manifest: []byte("manifest " + label),
		ManifestHash: hashOf("manifest " + label), TargetHash: hashOf("target " + label),
		BaseCertificateHash: hashOf("base " + label), BaseKeyEpoch: keyEpoch - 1, Role: role,
		OwnSeat: "seat-1", ExpiresAt: s.now.Add(time.Hour), AdmittedAt: s.now,
	}
}

// answer is a stored part for the seat of the try.
func (s *transferStore) answer(try transfer.Try, seat string) transfer.Answer {
	return transfer.Answer{
		AccountID: try.AccountID, KeyEpoch: try.KeyEpoch, Seat: seat, AttemptID: try.AttemptID,
		BackupHash: hashOf("copy " + seat),
		Part:       transfer.Signed{Canonical: []byte("part " + seat), IdentitySignature: fixedBytes(0x5a, 64)},
		StoredAt:   s.now,
	}
}

// do runs fn in one signer-process unit after locking the store's vault.
func (s *transferStore) do(t *testing.T, fn func(ctx context.Context) error) error {
	t.Helper()

	return s.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := s.vaults.GetLockByVaultID(ctx, s.vault.VaultID)
		if err != nil {
			return err
		}

		return fn(ctx)
	})
}

func (s *transferStore) putTry(t *testing.T, value transfer.Try) bool {
	t.Helper()

	var stored bool

	require.NoError(t, s.do(t, func(ctx context.Context) error {
		var err error
		stored, err = s.tries.PutTry(ctx, value)

		return err
	}))

	return stored
}

// storedTry reads the account's try when it is at the key epoch.
func (s *transferStore) storedTry(t *testing.T, accountID ids.AccountID, keyEpoch uint64) (*transfer.Try, bool) {
	t.Helper()

	stored, found, err := s.tries.AccountTry(t.Context(), accountID)
	require.NoError(t, err)

	if !found || stored.KeyEpoch != keyEpoch {
		return nil, false
	}

	return stored, true
}

func newAccountID() ids.AccountID {
	return ids.AccountID(uuid.Must(uuid.NewV7()))
}

// A try is stored once per account: a second insert at the key stores
// nothing and leaves the first try as it was, and one at another epoch of
// the account is refused by transfer_tries_one_per_account_key. The try
// reads back by its account and by its attempt.
func TestATryIsOnePerAccount(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	accountID := newAccountID()

	first := store.try(accountID, 1, "first", transfer.RoleNew)
	require.True(t, store.putTry(t, first))
	require.False(t, store.putTry(t, store.try(accountID, 1, "second", transfer.RoleKept)),
		"a second try of the epoch was stored")

	stored, found := store.storedTry(t, accountID, 1)
	require.True(t, found)
	require.Equal(t, first, *stored)

	byAttempt, found, err := store.tries.TryByAttempt(t.Context(), first.AttemptID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, first, *byAttempt)

	err = store.do(t, func(ctx context.Context) error {
		_, putErr := store.tries.PutTry(ctx, store.try(accountID, 2, "later", transfer.RoleKept))

		return putErr
	})
	require.ErrorIs(t, err, errorz.StorageFailure)

	postgresError, ok := errorsAsPg(err)
	require.True(t, ok, "%v", err)
	require.Equal(t, "transfer_tries_one_per_account_key", postgresError.ConstraintName)

	stored, found = store.storedTry(t, accountID, 1)
	require.True(t, found, "a refused try replaced the stored one")
	require.Equal(t, first, *stored)

	has, err := store.tries.HasTries(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, has)

	has, err = store.tries.HasTries(t.Context(), newAccountID())
	require.NoError(t, err)
	require.False(t, has)
}

// A try's answers go with it when the signer process deletes the try: the
// process holds no DELETE on the answers, and the cascade removes them.
func TestDeletingATryTakesItsAnswers(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "deleted", transfer.RoleKept)
	require.True(t, store.putTry(t, value))

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		stored, err := store.tries.PutAnswer(ctx, store.answer(value, "seat-2"))
		require.True(t, stored)

		return err
	}))

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		return store.tries.DeleteTry(ctx, value.AccountID, value.KeyEpoch)
	}))

	_, found := store.storedTry(t, value.AccountID, value.KeyEpoch)
	require.False(t, found)

	_, found, err := store.tries.Answer(t.Context(), value.AccountID, value.KeyEpoch, "seat-2")
	require.NoError(t, err)
	require.False(t, found, "an answer outlived its try")
}

// An answer is stored once per try and seat and reads back as stored; one
// that names the attempt of a try since replaced is refused with
// ErrTryGone, and the replacing try keeps no answer of it.
func TestAnAnswerOfAReplacedTryIsRefused(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	accountID := newAccountID()
	replaced := store.try(accountID, 1, "replaced", transfer.RoleKept)
	require.True(t, store.putTry(t, replaced))

	refusal := store.answer(replaced, "seat-3")
	refusal.Refusal = "copy_unknown"

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		stored, err := store.tries.PutAnswer(ctx, refusal)
		require.True(t, stored)

		return err
	}))

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		again := store.answer(replaced, "seat-3")
		stored, err := store.tries.PutAnswer(ctx, again)
		require.False(t, stored, "a second answer for the seat was stored")

		return err
	}))

	stored, found, err := store.tries.Answer(t.Context(), accountID, 1, "seat-3")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, refusal, *stored)

	replacing := store.try(accountID, 1, "replacing", transfer.RoleKept)
	require.NoError(t, store.do(t, func(ctx context.Context) error {
		err := store.tries.DeleteTry(ctx, accountID, 1)
		if err != nil {
			return err
		}

		inserted, err := store.tries.PutTry(ctx, replacing)
		require.True(t, inserted)

		return err
	}))

	err = store.do(t, func(ctx context.Context) error {
		_, putErr := store.tries.PutAnswer(ctx, store.answer(replaced, "seat-2"))

		return putErr
	})
	require.ErrorIs(t, err, transfer.ErrTryGone)

	_, found, err = store.tries.Answer(t.Context(), accountID, 1, "seat-2")
	require.NoError(t, err)
	require.False(t, found)
}

// An attestation is written once, only on a try of role new and only under
// the attempt the try holds.
func TestAnAttestationIsWrittenOnceOnANewTry(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	fresh := store.try(newAccountID(), 1, "new", transfer.RoleNew)
	kept := store.try(newAccountID(), 1, "kept", transfer.RoleKept)
	require.True(t, store.putTry(t, fresh))
	require.True(t, store.putTry(t, kept))

	attestation := transfer.Signed{Canonical: []byte("attestation"), IdentitySignature: fixedBytes(0x5b, 64)}
	other := transfer.Signed{Canonical: []byte("another attestation"), IdentitySignature: fixedBytes(0x5c, 64)}
	attest := func(value transfer.Try, attemptID ids.AttemptID, signed transfer.Signed) bool {
		var written bool

		require.NoError(t, store.do(t, func(ctx context.Context) error {
			var err error
			written, err = store.tries.Attest(ctx, value.AccountID, value.KeyEpoch, attemptID, signed, store.now)

			return err
		}))

		return written
	}

	require.False(t, attest(kept, kept.AttemptID, attestation), "a kept try was attested")
	require.False(t, attest(fresh, ids.AttemptID(uuid.Must(uuid.NewV7())), attestation),
		"another attempt's attestation was written")
	require.True(t, attest(fresh, fresh.AttemptID, attestation))
	require.False(t, attest(fresh, fresh.AttemptID, other), "an attestation was rewritten")

	stored, found := store.storedTry(t, fresh.AccountID, 1)
	require.True(t, found)
	require.Equal(t, &attestation, stored.Attestation)
}

// The table's checks refuse what no admitted try or stored answer has, each
// by its own name.
func TestTheTryShapeIsEnforced(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)

	refusedBy := func(t *testing.T, constraints []string, fn func(ctx context.Context) error) {
		t.Helper()

		err := store.do(t, fn)
		require.ErrorIs(t, err, errorz.StorageFailure)

		postgresError, ok := errorsAsPg(err)
		require.True(t, ok, "%v", err)
		require.Contains(t, constraints, postgresError.ConstraintName)
	}

	putTry := func(value transfer.Try) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			_, err := store.tries.PutTry(ctx, value)

			return err
		}
	}

	epochZero := store.try(newAccountID(), 1, "epoch zero", transfer.RoleNew)
	epochZero.KeyEpoch, epochZero.BaseKeyEpoch = 0, 0
	// No base epoch lies below epoch 0, so the base's check refuses it too.
	refusedBy(t, []string{"transfer_tries_key_epoch_check", "transfer_tries_base_key_epoch_check"},
		putTry(epochZero))

	baseNotBelow := store.try(newAccountID(), 3, "base not below", transfer.RoleNew)
	baseNotBelow.BaseKeyEpoch = 3
	refusedBy(t, []string{"transfer_tries_base_key_epoch_check"}, putTry(baseNotBelow))

	oversized := store.try(newAccountID(), 1, "oversized", transfer.RoleNew)
	oversized.Manifest = bytes.Repeat([]byte{0x6d}, 2049)
	refusedBy(t, []string{"transfer_tries_manifest_canonical_check"}, putTry(oversized))

	kept := store.try(newAccountID(), 1, "kept", transfer.RoleKept)
	require.True(t, store.putTry(t, kept))

	_, err := store.owner.Exec(t.Context(), `
		UPDATE transfer_tries
		SET attestation_canonical = '\x01', attestation_signature = $2, attested_at = now()
		WHERE account_id = $1`, kept.AccountID.UUID(), fixedBytes(0x5a, 64))
	postgresError, ok := errorsAsPg(err)
	require.True(t, ok, "%v", err)
	require.Equal(t, "transfer_tries_attestation_shape_check", postgresError.ConstraintName,
		"a kept try took an attestation")

	unknown := store.answer(kept, "seat-2")
	unknown.Refusal = "not_a_core_refusal"
	refusedBy(t, []string{"transfer_answers_refusal_check"}, func(ctx context.Context) error {
		_, putErr := store.tries.PutAnswer(ctx, unknown)

		return putErr
	})

	var rows int
	require.NoError(t, store.owner.QueryRow(t.Context(),
		`SELECT (SELECT count(*) FROM transfer_tries) + (SELECT count(*) FROM transfer_answers)`).Scan(&rows))
	require.Equal(t, 1, rows, "a refused row was stored")
}

// The API process reads nothing of a transfer.
func TestTheAPIRoleReadsNoTransferRow(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "hidden", transfer.RoleKept)
	require.True(t, store.putTry(t, value))

	_, _, err := store.apiTries.AccountTry(t.Context(), value.AccountID)
	requirePermissionDenied(t, err, "the API process read a try")

	_, _, err = store.apiTries.Answer(t.Context(), value.AccountID, value.KeyEpoch, "seat-2")
	requirePermissionDenied(t, err, "the API process read an answer")
}

// requirePermissionDenied asserts that the database refused the statement
// for want of a privilege.
func requirePermissionDenied(t *testing.T, err error, message string) {
	t.Helper()

	postgresError, ok := errorsAsPg(err)
	require.True(t, ok, "%s: %v", message, err)
	require.Equal(t, "42501", postgresError.Code, message)
}

// The event types the chain records once per fact are exactly what the
// storage can find by type and payload: each is covered by the predicate of
// the index and by the type list of the statement that reads it, and the two
// lists are the same.
func TestTheOncePerFactTypesAreTheIndexedOnes(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)

	var predicate string
	require.NoError(t, testDB.owner.QueryRow(t.Context(), `
		SELECT pg_get_expr(i.indpred, i.indrelid)
		FROM pg_index AS i
		JOIN pg_class AS c ON c.oid = i.indexrelid
		WHERE c.relname = 'audit_events_once_fact_idx'`).Scan(&predicate))

	indexed := quotedNames(predicate)

	source, err := os.ReadFile(filepath.Join("sql", "audit_events.sql"))
	require.NoError(t, err)

	_, statement, found := strings.Cut(string(source), "-- name: AuditEventFindByTypeAndPayload")
	require.True(t, found, "the statement is not in sql/audit_events.sql")

	statement, _, _ = strings.Cut(statement, ";")
	_, list, found := strings.Cut(statement, "event_type IN (")
	require.True(t, found, "the statement names no type list")

	list, _, _ = strings.Cut(list, ")")
	searched := quotedNames(list)

	for _, eventType := range audit.RecordedOnceTypes() {
		require.Contains(t, indexed, string(eventType),
			"the predicate of audit_events_once_fact_idx is behind: it does not cover %s", eventType)
		require.Contains(t, searched, string(eventType),
			"the type list of AuditEventFindByTypeAndPayload is behind: it does not name %s", eventType)
	}

	require.ElementsMatch(t, indexed, searched,
		"the index predicate and the statement's type list name different types")
}

// The lookup of each once-per-fact type, the two this schema indexes ahead
// of their writers included, is served by audit_events_once_fact_idx: the
// statement's type list is the index predicate, so every plan can use it.
func TestTheOnceIndexServesTheTransferEvents(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)

	source, err := os.ReadFile(filepath.Join("sql", "audit_events.sql"))
	require.NoError(t, err)

	_, statement, found := strings.Cut(string(source), "-- name: AuditEventFindByTypeAndPayload :one")
	require.True(t, found, "the statement is not in sql/audit_events.sql")

	statement, _, _ = strings.Cut(statement, ";")

	for _, eventType := range []string{
		"restore_part_issued", "share_restored", "account_refused_max_accounts", "transfer_key_attested",
		"transfer_certificate_accepted", "account_switched",
	} {
		query := strings.NewReplacer(
			"sqlc.arg('event_type')", "'"+eventType+"'",
			"sqlc.arg('event_payload_hash')", "'"+hashOf("payload")+"'",
		).Replace(statement)

		var plan strings.Builder

		require.NoError(t, inRollback(t, testDB.owner, func(tx pgx.Tx) error {
			_, execErr := tx.Exec(t.Context(), "SET LOCAL enable_seqscan = off")
			require.NoError(t, execErr)

			rows, queryErr := tx.Query(t.Context(), "EXPLAIN "+query)
			require.NoError(t, queryErr)

			defer rows.Close()

			for rows.Next() {
				var line string
				require.NoError(t, rows.Scan(&line))
				plan.WriteString(line + "\n")
			}

			return rows.Err()
		}))

		require.Contains(t, plan.String(), "audit_events_once_fact_idx",
			"the lookup of %s is not served by the index:\n%s", eventType, plan.String())
	}
}

// quotedNames lists the single-quoted names in text, in order.
func quotedNames(text string) []string {
	matches := regexp.MustCompile(`'([a-z_]+)'`).FindAllStringSubmatch(text, -1)
	names := make([]string, 0, len(matches))

	for _, match := range matches {
		names = append(names, match[1])
	}

	return names
}

// An account counts once against the limit: through its provisioning or
// active row, with or without a try; and an account without such a row
// through its try or its acceptance above key epoch zero, once when it has
// both. A failed row counts nothing for itself, nor does its acceptance at
// key epoch zero, but its try counts it.
func TestTheCountHoldsAnAcceptedAccountWithoutARow(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	owner := postgres.NewHandle(store.owner)
	accounts := postgres.NewAccountRepo(owner)

	count := func() int64 {
		counted, err := accounts.CountNonterminal(t.Context())
		require.NoError(t, err)

		return counted
	}

	accept := func(accountID ids.AccountID, vaultID ids.VaultID, keyEpoch int64) {
		label := accountID.String()
		_, err := store.owner.Exec(t.Context(), `
			INSERT INTO account_acceptances (
				account_id, vault_id, key_epoch, certificate_hash, acceptance_bytes, acceptance_hash, accepted_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			accountID.UUID(), vaultID.UUID(), keyEpoch, hashOf("certificate "+label),
			[]byte("acceptance "+label), hashOf("acceptance "+label), store.now)
		require.NoError(t, err)
	}

	require.Zero(t, count())

	accepted := newAccountID()
	accept(accepted, store.vault.VaultID, 2)
	require.Equal(t, int64(1), count(), "an acceptance above key epoch zero did not count its account")

	require.True(t, store.putTry(t, store.try(accepted, 3, "accepted", transfer.RoleNew)))
	require.Equal(t, int64(1), count(), "an account with a try and an acceptance counted twice")

	failed := heldAccount(t, owner, account.StateFailed)
	accept(failed.AccountID, failed.VaultID, 0)
	require.Equal(t, int64(1), count(), "a failed account or its acceptance at key epoch zero counted")

	require.True(t, store.putTry(t, store.try(failed.AccountID, 1, "failed", transfer.RoleKept)))
	require.Equal(t, int64(2), count(), "the try of a failed account did not count it once")

	active := heldAccount(t, owner, account.StateProvisioning)
	certificateHash := hashOf("certificate of " + active.AccountID.String())
	_, err := store.owner.Exec(t.Context(), `
		INSERT INTO account_certificates (
			account_id, key_epoch, certificate_bytes, certificate_hash,
			acceptance_bytes, acceptance_hash, created_at, updated_at
		) VALUES ($1, 0, '\x01', $2, '\x02', $3, $4, $4)`,
		active.AccountID.UUID(), certificateHash, hashOf("acceptance of "+active.AccountID.String()), store.now)
	require.NoError(t, err)
	_, err = store.owner.Exec(t.Context(), `
		UPDATE accounts
		SET state = 'active', public_key = $2, address = '0x9f26', active_certificate_hash = $3
		WHERE account_id = $1`, active.AccountID.UUID(), make([]byte, 65), certificateHash)
	require.NoError(t, err)
	require.Equal(t, int64(3), count())

	require.True(t, store.putTry(t, store.try(active.AccountID, 1, "active", transfer.RoleKept)))
	require.Equal(t, int64(3), count(), "an active account with a try counted twice")
}

// heldAccount is an account row of its own vault in the state, through the
// repositories themselves.
func heldAccount(t *testing.T, owner postgres.Handle, state account.State) *account.Account {
	t.Helper()

	_, value := repositoryTestSeededAccount(t, owner)
	if state == account.StateProvisioning {
		return value
	}

	value.State = state
	value.FailureCode = null.From("key_generation_failed")

	require.NoError(t, postgres.NewManager(owner).Do(t.Context(), func(ctx context.Context) error {
		affected, err := postgres.NewAccountRepo(owner).UpdateProjection(ctx, value)
		require.Equal(t, int64(1), affected)

		return err
	}))

	return value
}

// An abort deletes the try only when its attempt, account and manifest hash
// all name it; any mismatch deletes nothing.
func TestAbortDeletesOnlyTheTryItNames(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "aborted", transfer.RoleKept)
	require.True(t, store.putTry(t, value))

	abort := func(attemptID ids.AttemptID, accountID ids.AccountID, manifestHash string) bool {
		var deleted bool

		require.NoError(t, store.do(t, func(ctx context.Context) error {
			var err error
			deleted, err = store.tries.DeleteAborted(ctx, attemptID, accountID, manifestHash)

			return err
		}))

		return deleted
	}

	require.False(t, abort(value.AttemptID, newAccountID(), value.ManifestHash), "another account's abort deleted")
	require.False(t, abort(value.AttemptID, value.AccountID, hashOf("another manifest")),
		"another manifest's abort deleted")
	require.False(t, abort(ids.AttemptID(uuid.Must(uuid.NewV7())), value.AccountID, value.ManifestHash),
		"another attempt's abort deleted")

	_, found := store.storedTry(t, value.AccountID, 1)
	require.True(t, found)

	require.True(t, abort(value.AttemptID, value.AccountID, value.ManifestHash))

	_, found = store.storedTry(t, value.AccountID, 1)
	require.False(t, found)
}

// The sweep deletes only the tries whose window ended by the given instant,
// at most the limit per call, the longest overdue first.
func TestExpiredTriesAreSweptOldestFirst(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	expiringAt := []time.Duration{-time.Hour, -3 * time.Hour, 0, time.Minute}
	tries := make([]transfer.Try, len(expiringAt))

	for index, offset := range expiringAt {
		tries[index] = store.try(newAccountID(), 1, "expiring", transfer.RoleKept)
		tries[index].ExpiresAt = store.now.Add(offset)
		require.True(t, store.putTry(t, tries[index]))
	}

	sweep := func(limit int32) int64 {
		swept, err := store.tries.ExpireSweep(t.Context(), store.now, limit)
		require.NoError(t, err)

		return swept
	}

	stored := func(value transfer.Try) bool {
		_, found := store.storedTry(t, value.AccountID, value.KeyEpoch)

		return found
	}

	require.Equal(t, int64(2), sweep(2))
	require.False(t, stored(tries[1]), "the longest overdue try was left")
	require.False(t, stored(tries[0]))
	require.True(t, stored(tries[2]), "the sweep went past its limit")

	require.Equal(t, int64(1), sweep(2))
	require.False(t, stored(tries[2]), "a try whose window ended at the instant was left")
	require.True(t, stored(tries[3]), "a try whose window is open was swept")

	require.Zero(t, sweep(2))
}

// An attempt id names one try: a try of another account or epoch under a
// stored attempt id is ErrAttemptReused, never a repeat, and stores nothing.
func TestAPutTryWithAReusedAttemptIdIsRefused(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	first := store.try(newAccountID(), 1, "first", transfer.RoleKept)
	require.True(t, store.putTry(t, first))

	for name, reused := range map[string]transfer.Try{
		"another account": store.try(newAccountID(), 1, "another account", transfer.RoleKept),
	} {
		reused.AttemptID = first.AttemptID

		err := store.do(t, func(ctx context.Context) error {
			_, putErr := store.tries.PutTry(ctx, reused)

			return putErr
		})
		require.ErrorIs(t, err, transfer.ErrAttemptReused, name)

		_, found := store.storedTry(t, reused.AccountID, reused.KeyEpoch)
		require.False(t, found, name)
	}
}

// restoredShare is a sealed share of the try, its sealed bytes and own
// public share standing in as bytes the repository does not read.
func (s *transferStore) restoredShare(try transfer.Try, marker byte) transfer.RestoredShare {
	return transfer.RestoredShare{
		AccountID: try.AccountID, KeyEpoch: try.KeyEpoch, AttemptID: null.From(try.AttemptID), Seat: try.OwnSeat,
		Suite: "suite", BackendVersion: "backend",
		Sealed: secret.Sealed{
			KDFVersion: 1, WrappedDEK: fixedBytes(marker, 40), DEKNonce: fixedBytes(marker, 12),
			Nonce: fixedBytes(marker, 12), Ciphertext: fixedBytes(marker, 64),
		},
		OwnPublicShare: fixedBytes(marker, 33), StoredAt: s.now,
	}
}

func (s *transferStore) putRestored(t *testing.T, share transfer.RestoredShare) error {
	t.Helper()

	return s.do(t, func(ctx context.Context) error { return s.tries.PutRestored(ctx, share) })
}

func (s *transferStore) attest(t *testing.T, try transfer.Try) {
	t.Helper()

	require.NoError(t, s.do(t, func(ctx context.Context) error {
		written, err := s.tries.Attest(ctx, try.AccountID, try.KeyEpoch, try.AttemptID,
			transfer.Signed{Canonical: []byte("attestation"), IdentitySignature: fixedBytes(0x5b, 64)}, s.now)
		require.True(t, written)

		return err
	}))
}

func (s *transferStore) restored(t *testing.T, accountID ids.AccountID) (*transfer.RestoredShare, bool) {
	t.Helper()

	share, found, err := s.tries.Restored(t.Context(), accountID)
	require.NoError(t, err)

	return share, found
}

// An account holds one restored share. A later restore of its try replaces
// it, and the try keeps its attestation; the share reads back as it was
// stored.
func TestARestoredShareReplacesTheAccountsPreviousOne(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	accountID := newAccountID()
	value := store.try(accountID, 1, "restored", transfer.RoleNew)
	require.True(t, store.putTry(t, value))

	store.attest(t, value)
	require.NoError(t, store.putRestored(t, store.restoredShare(value, 0x11)))

	stored, found := store.restored(t, accountID)
	require.True(t, found)
	require.Equal(t, store.restoredShare(value, 0x11), *stored)

	require.NoError(t, store.putRestored(t, store.restoredShare(value, 0x22)))

	stored, found = store.restored(t, accountID)
	require.True(t, found)
	require.Equal(t, store.restoredShare(value, 0x22), *stored)

	var rows int
	require.NoError(t, store.owner.QueryRow(t.Context(), "SELECT count(*) FROM restored_shares").Scan(&rows))
	require.Equal(t, 1, rows)

	kept, found := store.storedTry(t, accountID, 1)
	require.True(t, found)
	require.NotNil(t, kept.Attestation, "the try of the stored share lost its attestation")
}

// A share names its try's attempt: one for an attempt no try of the account
// and epoch holds stores nothing.
func TestARestoredShareOfNoStoredTryIsRefused(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "stored", transfer.RoleNew)
	require.True(t, store.putTry(t, value))

	other := value
	other.AttemptID = ids.AttemptID(newAccountID().UUID())

	require.ErrorIs(t, store.putRestored(t, store.restoredShare(other, 0x33)), transfer.ErrTryGone)

	_, found := store.restored(t, value.AccountID)
	require.False(t, found)
}

// A restored share belongs to its try: an abort, the end of the window and
// a replacement of the try each take it with the try.
//
//nolint:tparallel,paralleltest // Subtests deliberately share one store, each with an account of its own.
func TestARestoredShareGoesWithItsTry(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)

	for name, drop := range map[string]func(t *testing.T, value transfer.Try){
		"an abort": func(t *testing.T, value transfer.Try) {
			t.Helper()

			require.NoError(t, store.do(t, func(ctx context.Context) error {
				deleted, err := store.tries.DeleteAborted(ctx, value.AttemptID, value.AccountID, value.ManifestHash)
				require.True(t, deleted)

				return err
			}))
		},
		"the sweep": func(t *testing.T, value transfer.Try) {
			t.Helper()

			swept, err := store.tries.ExpireSweep(t.Context(), value.ExpiresAt, 10)
			require.NoError(t, err)
			require.Positive(t, swept)
		},
		"a replacement": func(t *testing.T, value transfer.Try) {
			t.Helper()

			require.NoError(t, store.do(t, func(ctx context.Context) error {
				return store.tries.DeleteTry(ctx, value.AccountID, value.KeyEpoch)
			}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			value := store.try(newAccountID(), 1, name, transfer.RoleNew)
			require.True(t, store.putTry(t, value))
			require.NoError(t, store.putRestored(t, store.restoredShare(value, 0x44)))

			drop(t, value)

			_, found := store.restored(t, value.AccountID)
			require.False(t, found, "the share outlived its try")
		})
	}
}

// The down refuses while a share is stored: the share exists nowhere else
// on the node.
func TestTheRestoredSharesDownRefusesWhileAShareExists(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "held", transfer.RoleNew)
	require.True(t, store.putTry(t, value))
	require.NoError(t, store.putRestored(t, store.restoredShare(value, 0x55)))

	err := inRollback(t, store.owner, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), downSQL(t, "000035_create_restored_shares"))

		return err
	})
	require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")

	require.NoError(t, inRollback(t, store.owner, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), "DELETE FROM restored_shares")
		require.NoError(t, err)

		_, err = tx.Exec(t.Context(), downSQL(t, "000035_create_restored_shares"))

		return err
	}), "the down of an empty table must run")
}

// keyAttest stores the key attestation of the try under the attempt in one
// signer-process unit and reports whether it did.
func (s *transferStore) keyAttest(
	t *testing.T, try transfer.Try, attemptID ids.AttemptID, signed transfer.Signed,
) (bool, error) {
	t.Helper()

	var written bool

	err := s.do(t, func(ctx context.Context) error {
		var attestErr error
		written, attestErr = s.tries.AttestKey(ctx, try.AccountID, try.KeyEpoch, attemptID, signed, s.now)

		return attestErr
	})

	return written, err
}

// A try holds one key attestation, written only under the attempt it was
// admitted with: a second one stores nothing and the first stays. A try of
// role new takes one without a restore attestation as well, as it does from
// a share an acceptance attests, and an oversized one is refused by its
// check.
func TestAKeyAttestationIsStoredOncePerTry(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	kept := store.try(newAccountID(), 1, "kept", transfer.RoleKept)
	fresh := store.try(newAccountID(), 1, "new", transfer.RoleNew)
	require.True(t, store.putTry(t, kept))
	require.True(t, store.putTry(t, fresh))

	first := transfer.Signed{Canonical: []byte("key attestation"), IdentitySignature: fixedBytes(0x61, 64)}
	second := transfer.Signed{Canonical: []byte("another key attestation"), IdentitySignature: fixedBytes(0x62, 64)}

	written, err := store.keyAttest(t, kept, ids.AttemptID(uuid.Must(uuid.NewV7())), first)
	require.NoError(t, err)
	require.False(t, written, "another attempt's key attestation was written")

	written, err = store.keyAttest(t, kept, kept.AttemptID, first)
	require.NoError(t, err)
	require.True(t, written)

	written, err = store.keyAttest(t, kept, kept.AttemptID, second)
	require.NoError(t, err)
	require.False(t, written, "a key attestation was rewritten")

	stored, found := store.storedTry(t, kept.AccountID, 1)
	require.True(t, found)
	require.Equal(t, &first, stored.KeyAttestation)

	refusedBy := func(constraint string, value transfer.Try, signed transfer.Signed) {
		t.Helper()

		_, attestErr := store.keyAttest(t, value, value.AttemptID, signed)
		require.ErrorIs(t, attestErr, errorz.StorageFailure)

		postgresError, ok := errorsAsPg(attestErr)
		require.True(t, ok, "%v", attestErr)
		require.Equal(t, constraint, postgresError.ConstraintName)
	}

	oversizedTry := store.try(newAccountID(), 1, "oversized", transfer.RoleKept)
	require.True(t, store.putTry(t, oversizedTry))
	refusedBy("transfer_tries_key_attestation_canonical_check", oversizedTry,
		transfer.Signed{Canonical: bytes.Repeat([]byte{0x6b}, 2049), IdentitySignature: fixedBytes(0x63, 64)})

	written, err = store.keyAttest(t, fresh, fresh.AttemptID, first)
	require.NoError(t, err)
	require.True(t, written, "a new try without a restore attestation took no key attestation")

	stored, found = store.storedTry(t, fresh.AccountID, 1)
	require.True(t, found)
	require.Nil(t, stored.Attestation)
	require.Equal(t, &first, stored.KeyAttestation)
}

// The down of the key attestation columns refuses while a try holds one:
// the hub holds the stored bytes, and a signature made again would differ.
func TestTheKeyAttestationDownRefusesWhileOneIsStored(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "held", transfer.RoleKept)
	require.True(t, store.putTry(t, value))

	written, err := store.keyAttest(t, value, value.AttemptID,
		transfer.Signed{Canonical: []byte("key attestation"), IdentitySignature: fixedBytes(0x65, 64)})
	require.NoError(t, err)
	require.True(t, written)

	// The later migrations go down first, as a downgrade runs them.
	downTo := func(tx pgx.Tx) error {
		for _, name := range []string{
			"000041_alter_transfer_successor_acceptance",
			"000040_create_account_acceptances",
			"000039_alter_audit_events_once_payload_index",
			"000038_create_transfer_self_tests",
			"000037_create_own_public_shares",
			"000036_alter_transfer_tries_key_attestation",
		} {
			_, execErr := tx.Exec(t.Context(), downSQL(t, name))
			if execErr != nil {
				return execErr
			}
		}

		return nil
	}

	err = inRollback(t, store.owner, downTo)
	require.Equal(t, "P0001", postgresCode(t, err), "the down must refuse by its own check")

	require.NoError(t, inRollback(t, store.owner, func(tx pgx.Tx) error {
		_, execErr := tx.Exec(t.Context(), "DELETE FROM transfer_tries")
		require.NoError(t, execErr)

		return downTo(tx)
	}), "the down without a key attestation must run")
}

// detach detaches the account's share from the try with the attempt in one
// signer-process unit and reports whether it did.
func (s *transferStore) detach(t *testing.T, accountID ids.AccountID, attemptID ids.AttemptID) bool {
	t.Helper()

	var detached bool

	require.NoError(t, s.do(t, func(ctx context.Context) error {
		var err error
		detached, err = s.tries.Detach(ctx, accountID, attemptID)

		return err
	}))

	return detached
}

// restoredRow is the account's restored share row as the owner reads it,
// every column included.
func (s *transferStore) restoredRow(t *testing.T, accountID ids.AccountID) string {
	t.Helper()

	var row string
	require.NoError(t, s.owner.QueryRow(t.Context(),
		`SELECT row_to_json(r)::text FROM restored_shares AS r WHERE r.account_id = $1`,
		accountID.UUID()).Scan(&row))

	return row
}

// An account has one try: the admission of a try at another key epoch
// under another attempt, under the account's try row lock, deletes the
// stored try with its answer and self-test and stores the new one, which
// is the account's try.
func TestAnAccountHasOneTry(t *testing.T) {
	t.Parallel()

	store := newSelfTestStore(t)
	accountID := newAccountID()
	earlier := store.try(accountID, 3, "earlier", transfer.RoleKept)
	require.True(t, store.putTry(t, earlier))

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		stored, err := store.tries.PutAnswer(ctx, store.answer(earlier, "seat-2"))
		require.True(t, stored)

		return err
	}))

	selfTest := store.selfTest(earlier, newQuorum())
	stored, err := store.put(t, selfTest)
	require.NoError(t, err)
	require.True(t, stored)

	later := store.try(accountID, 7, "later", transfer.RoleKept)
	require.NoError(t, store.do(t, func(ctx context.Context) error {
		locked, found, lockErr := store.tries.LockAccountTry(ctx, accountID)
		require.NoError(t, lockErr)
		require.True(t, found)
		require.Equal(t, earlier, *locked)

		deleteErr := store.tries.DeleteTry(ctx, accountID, locked.KeyEpoch)
		if deleteErr != nil {
			return deleteErr
		}

		inserted, putErr := store.tries.PutTry(ctx, later)
		require.True(t, inserted)

		return putErr
	}))

	current, found, err := store.tries.AccountTry(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, later, *current)

	_, found, err = store.tries.Answer(t.Context(), accountID, 3, "seat-2")
	require.NoError(t, err)
	require.False(t, found, "the replaced try's answer outlived it")

	_, found, err = store.selfTests.SelfTest(t.Context(), selfTest.AttemptID)
	require.NoError(t, err)
	require.False(t, found, "the replaced try's self-test outlived it")
}

// A share detached from its try outlives the abort of the try, its
// replacement by another try and the sweep past its window; it keeps the
// key epoch it was sealed under. An attached share goes with its try in
// each case (TestARestoredShareGoesWithItsTry).
//
//nolint:tparallel,paralleltest // Subtests deliberately share one store, each with an account of its own.
func TestADetachedShareOutlivesAbortsReplacementsAndTheSweep(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)

	for name, drop := range map[string]func(t *testing.T, value transfer.Try){
		"an abort": func(t *testing.T, value transfer.Try) {
			t.Helper()

			require.NoError(t, store.do(t, func(ctx context.Context) error {
				deleted, err := store.tries.DeleteAborted(ctx, value.AttemptID, value.AccountID, value.ManifestHash)
				require.True(t, deleted)

				return err
			}))
		},
		"a replacement": func(t *testing.T, value transfer.Try) {
			t.Helper()

			require.NoError(t, store.do(t, func(ctx context.Context) error {
				err := store.tries.DeleteTry(ctx, value.AccountID, value.KeyEpoch)
				if err != nil {
					return err
				}

				inserted, err := store.tries.PutTry(ctx, store.try(value.AccountID, 4, "replacing", transfer.RoleNew))
				require.True(t, inserted)

				return err
			}))
		},
		"the sweep": func(t *testing.T, value transfer.Try) {
			t.Helper()

			swept, err := store.tries.ExpireSweep(t.Context(), value.ExpiresAt.Add(time.Hour), 10)
			require.NoError(t, err)
			require.Positive(t, swept)
		},
	} {
		t.Run(name, func(t *testing.T) {
			value := store.try(newAccountID(), 2, name, transfer.RoleNew)
			require.True(t, store.putTry(t, value))
			require.NoError(t, store.putRestored(t, store.restoredShare(value, 0x46)))
			require.True(t, store.detach(t, value.AccountID, value.AttemptID))

			drop(t, value)

			_, found := store.storedTry(t, value.AccountID, value.KeyEpoch)
			require.False(t, found, "the try was not dropped")

			share, found := store.restored(t, value.AccountID)
			require.True(t, found, "the detached share went with its try")
			require.True(t, share.Attested())

			want := store.restoredShare(value, 0x46)
			want.AttemptID = null.Null[ids.AttemptID]{}
			require.Equal(t, want, *share)
		})
	}
}

// Detach changes only the share of the try with the attempt: another
// attempt's detach reports false and changes nothing, the share's own
// reports true once, and a second one reports false.
func TestDetachChangesOnlyTheShareOfThatAttempt(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "detached", transfer.RoleNew)
	require.True(t, store.putTry(t, value))
	require.NoError(t, store.putRestored(t, store.restoredShare(value, 0x47)))

	before := store.restoredRow(t, value.AccountID)
	require.False(t, store.detach(t, value.AccountID, ids.AttemptID(uuid.Must(uuid.NewV7()))),
		"another attempt detached the share")
	require.False(t, store.detach(t, newAccountID(), value.AttemptID), "another account's detach reported one")
	require.Equal(t, before, store.restoredRow(t, value.AccountID))

	require.True(t, store.detach(t, value.AccountID, value.AttemptID))
	require.False(t, store.detach(t, value.AccountID, value.AttemptID), "a detached share was detached again")

	share, found := store.restored(t, value.AccountID)
	require.True(t, found)
	require.True(t, share.Attested())
}

// A later restore never replaces a share an acceptance attests: it is
// ErrShareAttested, stores nothing, and the stored share stays byte for
// byte.
func TestALaterRestoreDoesNotReplaceAnAttestedShare(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	accountID := newAccountID()
	first := store.try(accountID, 1, "attested", transfer.RoleNew)
	require.True(t, store.putTry(t, first))
	require.NoError(t, store.putRestored(t, store.restoredShare(first, 0x48)))
	require.True(t, store.detach(t, accountID, first.AttemptID))

	before := store.restoredRow(t, accountID)

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		err := store.tries.DeleteTry(ctx, accountID, first.KeyEpoch)
		if err != nil {
			return err
		}

		inserted, err := store.tries.PutTry(ctx, store.try(accountID, 2, "later", transfer.RoleNew))
		require.True(t, inserted)

		return err
	}))

	later, found := store.storedTry(t, accountID, 2)
	require.True(t, found)

	err := store.putRestored(t, store.restoredShare(*later, 0x49))
	require.ErrorIs(t, err, transfer.ErrShareAttested)
	require.Equal(t, before, store.restoredRow(t, accountID), "the attested share changed")
}

// LockRestored reads the account's share under its row lock, attached or
// detached; false when there is none.
func TestLockRestoredReadsTheShare(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "locked", transfer.RoleNew)
	require.True(t, store.putTry(t, value))

	lock := func(accountID ids.AccountID) (*transfer.RestoredShare, bool) {
		var (
			share *transfer.RestoredShare
			found bool
		)

		require.NoError(t, store.do(t, func(ctx context.Context) error {
			var err error
			share, found, err = store.tries.LockRestored(ctx, accountID)

			return err
		}))

		return share, found
	}

	_, found := lock(value.AccountID)
	require.False(t, found)

	require.NoError(t, store.putRestored(t, store.restoredShare(value, 0x4a)))

	share, found := lock(value.AccountID)
	require.True(t, found)
	require.Equal(t, store.restoredShare(value, 0x4a), *share)

	require.True(t, store.detach(t, value.AccountID, value.AttemptID))

	share, found = lock(value.AccountID)
	require.True(t, found)
	require.True(t, share.Attested())
}
