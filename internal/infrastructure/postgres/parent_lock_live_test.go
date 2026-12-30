package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The account row lock leaves free the key share an insert referencing the
// account takes through its foreign key. A unit that holds the audit chain
// and files an event under the account without holding the account row (a
// manager's decision, an announcement store, a signing result, a backup
// confirmation) would otherwise wait for a unit of the account service that
// holds the row and waits for the audit chain, in a cycle.
func TestAnAuditInsertUnderTheAccountDoesNotWaitOnTheAccountRowLock(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	worker := postgres.NewHandle(connectAsRole(t, testDB, signerRole))
	parent, value := repositoryTestSeededAccount(t, worker)

	signerID := uuid.Must(uuid.NewV7())
	repositoryTestSignerIdentity(t, testDB.owner, signerID, repositoryTestTime())

	holder := postgres.NewHandle(connectAsRole(t, testDB, signerRole))
	release, held := heldUnit(t, holder, func(ctx context.Context) error {
		_, _, err := postgres.NewAccountRepo(holder).GetLockByAccountID(ctx, value.AccountID)

		return err
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	require.NoError(t, postgres.NewManager(worker).Do(ctx, func(ctx context.Context) error {
		events := postgres.NewAuditEventRepo(worker)

		err := events.LockChain(ctx)
		if err != nil {
			return err
		}

		now := repositoryTestTime()

		return events.Insert(ctx, &audit.Event{
			ActorKind: audit.ActorKindSystem, EventID: ids.EventID(uuid.Must(uuid.NewV7())),
			SignerID: ids.SignerID(signerID),
			VaultID:  null.From(parent.VaultID), AccountID: null.From(value.AccountID),
			EventType:      audit.EventTypeTransactionReceived,
			CanonicalBytes: []byte("event"), CanonicalHash: hashOf("event"),
			IdentitySignature: []byte("signature"), CreatedAt: now, UpdatedAt: now,
		})
	}), "the audit insert does not wait for the unit holding the account row")

	release()
	require.NoError(t, <-held)
}

// The epoch row lock leaves free the key share an insert referencing the
// epoch takes. The announcement store inserts a transaction of the account's
// key epoch while it holds no row of the account, and the units of the
// account service that move the epoch hold its row until they commit.
func TestATransactionInsertDoesNotWaitOnTheEpochRowLock(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	worker := postgres.NewHandle(connectAsRole(t, testDB, signerRole))
	_, value := repositoryTestSeededAccount(t, worker)

	holder := postgres.NewHandle(connectAsRole(t, testDB, signerRole))
	release, held := heldUnit(t, holder, func(ctx context.Context) error {
		_, _, err := postgres.NewEpochRepo(holder).GetLockByAccountIDAndKeyEpoch(ctx, value.AccountID, value.KeyEpoch)

		return err
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	intent := repositoryTestTransaction(uuid.Must(uuid.NewV7()), value.AccountID, []byte("intent"))
	inserted := false

	require.NoError(t, postgres.NewManager(worker).Do(ctx, func(ctx context.Context) error {
		var err error
		inserted, err = postgres.NewTransactionRepo(worker).Insert(ctx, intent)

		return err
	}), "the transaction insert does not wait for the unit holding the epoch row")
	require.True(t, inserted)

	release()
	require.NoError(t, <-held)
}

// The key material row lock leaves free the key share an insert referencing
// the material takes. A kept holder caches its own public share in a unit of
// its own that holds no other row, and key activation holds the material row
// until it commits.
func TestAnOwnShareInsertDoesNotWaitOnTheKeyMaterialRowLock(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabaseOnShared(t)
	worker := postgres.NewHandle(connectAsRole(t, testDB, signerRole))
	_, value := repositoryTestSeededAccount(t, worker)

	material := repositoryTestMaterial(value, value.KeyEpoch, []byte("sealed"), 'a')
	stored, err := postgres.NewMaterialRepo(worker).Insert(t.Context(), material)
	require.NoError(t, err)
	require.True(t, stored)

	holder := postgres.NewHandle(connectAsRole(t, testDB, signerRole))
	release, held := heldUnit(t, holder, func(ctx context.Context) error {
		_, _, lockErr := postgres.NewMaterialRepo(holder).GetLockByAccountIDAndKeyEpoch(
			ctx, value.AccountID, value.KeyEpoch)

		return lockErr
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	require.NoError(t, postgres.NewManager(worker).Do(ctx, func(ctx context.Context) error {
		return postgres.NewOwnShareRepo(worker).Put(
			ctx, value.AccountID, value.KeyEpoch, fixedBytes(0x02, 33), repositoryTestTime())
	}), "the own share insert does not wait for the unit holding the key material row")

	release()
	require.NoError(t, <-held)
}
