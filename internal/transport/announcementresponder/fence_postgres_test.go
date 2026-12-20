package announcementresponder_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/sessiontest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

const migrationsFromHere = "../../../database/postgres/migrations"

// The fence has to be DURABLE before the connection exists, not merely
// assigned: the hello signs a generation the Hub will accept, and a signer
// that lost power an instant later must come back knowing it already used it.
//
// Nothing in the fake repository can show that. This test reads the row from a
// SEPARATE connection, at the moment the dialer is called — so what it
// observes is a committed transaction, not this session's own uncommitted view.
//
//nolint:paralleltest // shares the process environment with the other database tests here.
func TestTheAdvancedGenerationIsCommittedBeforeTheDialBegins(t *testing.T) {
	database := pgtest.New(t, migrationsFromHere)
	pool := database.Pool(t)

	hub := newHubKeys(t)
	self := newFakeIdentity(t)

	seedPairing(t, pool, hub)

	repo := postgres.NewHubPairingRepo(postgres.NewHandle(pool))
	manager := postgres.NewManager(postgres.NewHandle(pool))

	// Read by a connection that is not the one the transaction ran on: an
	// uncommitted increment is invisible here by construction. pgtest's owner
	// connection is exactly that -- a separate session, opened before the
	// pool the fence writes through, and one this test does not have to pay
	// for out of the server's connection budget.
	observer := database.Owner

	seen := make(chan int64, 4)
	dialer := newFakeDialer(func() (announcementresponder.Stream, error) {
		seen <- committedGeneration(t, observer)

		return newFakeStream(), nil
	})

	// The stop lands as soon as the first dial is observed: whether the
	// session's relay strand reached its attach before the interrupt is the
	// race this test itself is driving, so the attach is armed, not pinned.
	mpc := announcementresponder.NewMockMPCReactions(t)
	mpc.EXPECT().Attach(mock.Anything).Return(sessiontest.IdleAttachment{Withdrawn: nil}).Maybe()

	supervisor := announcementresponder.NewSupervisor(announcementresponder.Dependencies{
		Dialer: dialer, Pairings: repo, Transactions: manager, Identity: self,
		Control: newFakeControls(), MPC: mpc,
		Drain:    &fakeDrain{into: &recorder{}, stall: false},
		Settings: newFakeSettings(defaultSignerName),
		Support:  newFakeSupport(),
		Config:   testConfig(),
	}, nil)

	tasks := taskgroup.New()
	tasks.Add(supervisor.Task(func() {}))

	runContext, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)

	go func() { stopped <- tasks.Run(runContext) }()

	t.Cleanup(func() {
		cancel()

		select {
		case shutdownErr := <-stopped:
			t.Logf("Supervisor joined during cleanup: %v", shutdownErr)
		case <-time.After(patience):
			t.Error("the supervisor never returned")
		}
	})

	select {
	case generation := <-seen:
		require.Equal(t, int64(8), generation,
			"the dialer was called before the advanced generation was committed")
	case <-time.After(patience):
		t.Fatal("the supervisor never dialled")
	}
}

func seedPairing(t *testing.T, pool *pgxpool.Pool, hub hubKeys) {
	t.Helper()

	repo := postgres.NewHubPairingRepo(postgres.NewHandle(pool))
	manager := postgres.NewManager(postgres.NewHandle(pool))

	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := repo.Insert(ctx, &pairing.HubPairing{
			HubID:               hub.id,
			IdentityPublicKey:   hub.public,
			IdentityFingerprint: string(hub.public.Fingerprint()),
			Endpoint:            "hub.invalid:9443",
			SessionGeneration:   7,
			PairedAt:            time.Now(),
		})
		require.NoError(t, err)
		require.True(t, inserted)

		return nil
	}))
}

func committedGeneration(t *testing.T, conn *pgx.Conn) int64 {
	t.Helper()

	var generation int64

	require.NoError(t, conn.QueryRow(context.WithoutCancel(t.Context()),
		"SELECT session_generation FROM hub_pairing").Scan(&generation))

	return generation
}
