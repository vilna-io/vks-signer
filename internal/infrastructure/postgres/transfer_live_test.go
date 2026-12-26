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

func (s *transferStore) storedTry(t *testing.T, accountID ids.AccountID, keyEpoch uint64) (*transfer.Try, bool) {
	t.Helper()

	stored, found, err := s.tries.Try(t.Context(), accountID, keyEpoch)
	require.NoError(t, err)

	return stored, found
}

func newAccountID() ids.AccountID {
	return ids.AccountID(uuid.Must(uuid.NewV7()))
}

// A try is stored once per account and key epoch: a second insert at the key
// stores nothing and leaves the first try as it was, while another epoch of
// the account stores a try of its own. The try reads back by its key and by
// its attempt.
func TestATryIsOnePerAccountAndEpoch(t *testing.T) {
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

	require.True(t, store.putTry(t, store.try(accountID, 2, "later", transfer.RoleKept)))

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
// the attempt the try holds; clearing it leaves the try without one, ready
// for the next.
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

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		return store.tries.ClearAttestation(ctx, fresh.AccountID, 1)
	}))

	stored, found = store.storedTry(t, fresh.AccountID, 1)
	require.True(t, found)
	require.Nil(t, stored.Attestation)
	require.True(t, attest(fresh, fresh.AttemptID, other))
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

	_, _, err := store.apiTries.Try(t.Context(), value.AccountID, value.KeyEpoch)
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
		WHERE c.relname = 'audit_events_once_payload_idx'`).Scan(&predicate))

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
			"the predicate of audit_events_once_payload_idx is behind: it does not cover %s", eventType)
		require.Contains(t, searched, string(eventType),
			"the type list of AuditEventFindByTypeAndPayload is behind: it does not name %s", eventType)
	}

	require.ElementsMatch(t, indexed, searched,
		"the index predicate and the statement's type list name different types")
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

// An account the node holds no row of counts once against the limit however
// many epochs its tries name; an account the node holds counts once with or
// without a try; a failed account counts neither for its row nor for its try.
func TestAnAccountWithoutStateCountsOnceAgainstTheLimit(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	owner := postgres.NewHandle(store.owner)
	accounts := postgres.NewAccountRepo(owner)

	count := func() int64 {
		counted, err := accounts.CountNonterminal(t.Context())
		require.NoError(t, err)

		return counted
	}

	require.Zero(t, count())

	withoutState := newAccountID()
	for epoch := uint64(1); epoch <= 3; epoch++ {
		require.True(t, store.putTry(t, store.try(withoutState, epoch, "without state", transfer.RoleNew)))
	}

	require.Equal(t, int64(1), count(), "the tries of one account counted it more than once")

	held := heldAccount(t, owner, account.StateProvisioning)
	require.True(t, store.putTry(t, store.try(held.AccountID, 1, "held", transfer.RoleKept)))
	require.Equal(t, int64(2), count(), "a held account with a try counted twice")

	failed := heldAccount(t, owner, account.StateFailed)
	require.True(t, store.putTry(t, store.try(failed.AccountID, 1, "failed", transfer.RoleKept)))
	require.Equal(t, int64(2), count(), "a failed account counted")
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

// The key epochs of the node's own certificates of an account, in order,
// and none of another account's.
func TestAcceptedKeyEpochsListsTheNodesOwnCertificates(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	database := postgres.NewHandle(testDB.owner)
	certificates := postgres.NewCertificateRepo(database)

	_, value := repositoryTestSeededAccount(t, database)
	_, other := repositoryTestSeededAccount(t, database)

	inserted, err := postgres.NewEpochRepo(database).Insert(t.Context(), &account.Epoch{
		AccountID: value.AccountID, KeyEpoch: 2, State: account.EpochStatePreparing,
		CreatedAt: repositoryTestTime(), UpdatedAt: repositoryTestTime(),
	})
	require.NoError(t, err)
	require.True(t, inserted)

	for _, certificate := range []*account.Certificate{
		repositoryTestCertificate(value, 2, 'a'),
		repositoryTestCertificate(value, 0, 'c'),
		repositoryTestCertificate(other, 0, 'e'),
	} {
		certified, certifyErr := certificates.Insert(t.Context(), certificate)
		require.NoError(t, certifyErr)
		require.True(t, certified)
	}

	epochs, err := certificates.AcceptedKeyEpochs(t.Context(), value.AccountID)
	require.NoError(t, err)
	require.Equal(t, []int64{0, 2}, epochs)

	epochs, err = certificates.AcceptedKeyEpochs(t.Context(), newAccountID())
	require.NoError(t, err)
	require.Empty(t, epochs)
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
		"another epoch":   store.try(first.AccountID, 2, "another epoch", transfer.RoleKept),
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
		AccountID: try.AccountID, KeyEpoch: try.KeyEpoch, AttemptID: try.AttemptID, Seat: try.OwnSeat,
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

// An account holds one restored share. A later one replaces it, and the try
// the replaced share belonged to loses its attestation with it, so no
// attestation outlives its share; the share reads back as it was stored.
func TestARestoredShareReplacesTheAccountsPreviousOne(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	accountID := newAccountID()
	first := store.try(accountID, 1, "first", transfer.RoleNew)
	second := store.try(accountID, 2, "second", transfer.RoleNew)
	require.True(t, store.putTry(t, first))
	require.True(t, store.putTry(t, second))

	store.attest(t, first)
	require.NoError(t, store.putRestored(t, store.restoredShare(first, 0x11)))

	stored, found := store.restored(t, accountID)
	require.True(t, found)
	require.Equal(t, store.restoredShare(first, 0x11), *stored)

	store.attest(t, second)
	require.NoError(t, store.putRestored(t, store.restoredShare(second, 0x22)))

	stored, found = store.restored(t, accountID)
	require.True(t, found)
	require.Equal(t, second.KeyEpoch, stored.KeyEpoch)
	var rows int
	require.NoError(t, store.owner.QueryRow(t.Context(), "SELECT count(*) FROM restored_shares").Scan(&rows))
	require.Equal(t, 1, rows)

	replaced, found := store.storedTry(t, accountID, 1)
	require.True(t, found, "the try of the replaced share was deleted")
	require.Nil(t, replaced.Attestation, "the try of the replaced share kept its attestation")

	kept, found := store.storedTry(t, accountID, 2)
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
// role new takes one only beside its restore attestation, and an oversized
// one is refused, each by its own check.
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

	refusedBy("transfer_tries_key_attestation_shape_check", fresh, first)

	oversizedTry := store.try(newAccountID(), 1, "oversized", transfer.RoleKept)
	require.True(t, store.putTry(t, oversizedTry))
	refusedBy("transfer_tries_key_attestation_canonical_check", oversizedTry,
		transfer.Signed{Canonical: bytes.Repeat([]byte{0x6b}, 2049), IdentitySignature: fixedBytes(0x63, 64)})

	store.attest(t, fresh)

	written, err = store.keyAttest(t, fresh, fresh.AttemptID, first)
	require.NoError(t, err)
	require.True(t, written, "a new try with its restore attestation took no key attestation")
}

// Clearing a try's restore attestation clears its key attestation in the
// same statement, so a key attestation never outlives the share it names.
func TestClearingTheAttestationTakesTheKeyAttestationToo(t *testing.T) {
	t.Parallel()

	store := newTransferStore(t)
	value := store.try(newAccountID(), 1, "cleared", transfer.RoleNew)
	require.True(t, store.putTry(t, value))
	store.attest(t, value)

	written, err := store.keyAttest(t, value, value.AttemptID,
		transfer.Signed{Canonical: []byte("key attestation"), IdentitySignature: fixedBytes(0x64, 64)})
	require.NoError(t, err)
	require.True(t, written)

	require.NoError(t, store.do(t, func(ctx context.Context) error {
		return store.tries.ClearAttestation(ctx, value.AccountID, value.KeyEpoch)
	}))

	stored, found := store.storedTry(t, value.AccountID, value.KeyEpoch)
	require.True(t, found)
	require.Nil(t, stored.Attestation)
	require.Nil(t, stored.KeyAttestation, "the key attestation outlived the restore attestation")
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
