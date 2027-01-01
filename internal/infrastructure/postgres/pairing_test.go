package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// POST /v1/hub-pairing/actions/confirm runs as vks_signer_api, and its commit
// path (internal/app/pairingservice.insert) takes the singleton's advisory
// lock and then calls HubPairingRepo.GetLockBySingleton — a plain SELECT ... FOR UPDATE —
// before ever inserting. This role holds SELECT and INSERT on hub_pairing and
// UPDATE of its updated_at; FOR UPDATE requires UPDATE privilege on at least
// one column of the target table, and without it Postgres refuses the whole
// statement up front — independent of whether any row exists.
// On the live stand this surfaced as STORAGE_FAILURE after the Hub had
// already consumed the one-time enrollment token, leaving the two sides
// inconsistent. Both shapes below are proved because the privilege check runs
// at plan time, not at row-match time: an empty table would already have
// failed exactly the same way as a populated one.
func TestHubPairingRepo_GetLock_APIRoleLocksAnEmptySingleton(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	api := connectAsRole(t, testDB, apiRole)
	database := postgres.NewHandle(api)
	repo := postgres.NewHubPairingRepo(database)
	manager := postgres.NewManager(database)

	err := manager.Do(t.Context(), func(ctx context.Context) error {
		lockErr := repo.LockHubPairing(ctx)
		require.NoError(t, lockErr)

		_, present, getErr := repo.GetLockBySingleton(ctx)
		require.False(t, present)

		return getErr
	})

	require.NoError(t, err, "the API role must be able to lock the empty singleton row")
}

func TestHubPairingRepo_GetLock_APIRoleLocksAPopulatedSingleton(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)

	seeded := seedHubPairing(t, postgres.NewHandle(testDB.owner))

	api := connectAsRole(t, testDB, apiRole)
	database := postgres.NewHandle(api)
	repo := postgres.NewHubPairingRepo(database)
	manager := postgres.NewManager(database)

	var locked *pairing.HubPairing

	err := manager.Do(t.Context(), func(ctx context.Context) error {
		lockErr := repo.LockHubPairing(ctx)
		require.NoError(t, lockErr)

		row, _, getErr := repo.GetLockBySingleton(ctx)
		locked = row

		return getErr
	})

	require.NoError(t, err, "the API role must be able to lock a populated singleton row")
	require.NotNil(t, locked)
	require.Equal(t, seeded.HubID, locked.HubID)
}

// seedHubPairing inserts the singleton as the database owner, which needs no
// role privilege of its own to prove — only GetLockBySingleton's FOR UPDATE is under
// test here.
func seedHubPairing(t *testing.T, database postgres.Handle) *pairing.HubPairing {
	t.Helper()

	now := time.Unix(1_700_000_000, 0).UTC()
	value := &pairing.HubPairing{
		HubID:               ids.HubID(uuid.Must(uuid.NewV7())),
		IdentityPublicKey:   []byte{0x01, 0x02, 0x03},
		IdentityFingerprint: "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Endpoint:            "hub.internal:9443",
		SessionGeneration:   0,
		PairedAt:            now,
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	inserted, err := postgres.NewHubPairingRepo(database).Insert(t.Context(), value)
	require.NoError(t, err)
	require.True(t, inserted)

	return value
}

// A database restored from an older copy holds a generation the hub has
// already seen from this node; the advance has to land above it anyway, and
// only the wall clock can say how far.
func TestAGenerationRestoredFromAnOlderDatabaseAdvancesPastTheClock(t *testing.T) {
	t.Parallel()

	testDB := newTestDatabase(t)
	seedHubPairing(t, postgres.NewHandle(testDB.owner))

	_, err := testDB.owner.Exec(t.Context(), "UPDATE hub_pairing SET session_generation = 5")
	require.NoError(t, err)

	worker := postgres.NewHandle(connectAsRole(t, testDB, signerRole))
	repo := postgres.NewHubPairingRepo(worker)
	manager := postgres.NewManager(worker)

	now := time.UnixMilli(1_900_000_000_000).UTC()

	advance := func() int64 {
		var advanced *pairing.HubPairing

		require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
			row, advanceErr := repo.AdvanceSessionGeneration(ctx, now)
			advanced = row

			return advanceErr
		}))

		return advanced.SessionGeneration
	}

	first := advance()
	require.GreaterOrEqual(t, first, now.UnixMilli())
	require.Equal(t, first+1, advance())
}
