package signer

import (
	"context"
	"sync"
	"testing"

	"github.com/gokern/watchdog"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/vilna-io/vks-core/chain"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// holdGraph puts a stub in front of the graph build that reports it was entered
// and then waits for release, so a test can read the probes while the build is
// in progress. Restoring the injector is registered on t; release is idempotent.
func holdGraph(t *testing.T) (<-chan struct{}, func()) {
	t.Helper()

	reached := make(chan struct{})
	gate := make(chan struct{})
	previous := wireGraph

	wireGraph = func(
		pool *pgxpool.Pool,
		custodian *keyprotector.SignerCustodian,
		session config.HubSessionConfig,
		track *watchdog.Track,
		hubTransport credentials.TransportCredentials,
		chains chain.Set,
		announcement pairing.Announcement,
	) (*announcementresponder.Supervisor, error) {
		close(reached)
		<-gate

		return previous(pool, custodian, session, track, hubTransport, chains, announcement)
	}

	var once sync.Once

	release := func() { once.Do(func() { close(gate) }) }

	t.Cleanup(func() {
		release()

		wireGraph = previous
	})

	return reached, release
}

// watchSignalContext makes Run report the signal context it derives on the
// returned channel; restoring the derivation is registered on t.
func watchSignalContext(t *testing.T) <-chan context.Context {
	t.Helper()

	derived := make(chan context.Context, 1)
	previous := notifyContext

	notifyContext = func(parent context.Context) (context.Context, context.CancelFunc) {
		ctx, stop := previous(parent)
		derived <- ctx

		return ctx, stop
	}

	t.Cleanup(func() { notifyContext = previous })

	return derived
}

// holdWithdrawal makes the drain park right after readiness is withdrawn: the
// first channel closes once it has, and the drain goes on only after release is
// called. Restoring the withdrawal is registered on t; release is idempotent.
func holdWithdrawal(t *testing.T) (<-chan struct{}, func()) {
	t.Helper()

	withdrawn := make(chan struct{})
	gate := make(chan struct{})
	previous := withdrawReadiness

	withdrawReadiness = func() {
		previous()
		close(withdrawn)
		<-gate
	}

	var once sync.Once

	release := func() { once.Do(func() { close(gate) }) }

	t.Cleanup(func() {
		release()

		withdrawReadiness = previous
	})

	return withdrawn, release
}

// AdoptedAttemptsForTest joins ceremonies and selfTests as the composition
// root joins the relay's adopted attempts.
func AdoptedAttemptsForTest(
	ceremonies, selfTests workersannouncementresponder.AdoptedAttempts,
) workersannouncementresponder.AdoptedAttempts {
	return adoptedAttempts{ceremonies: ceremonies, selfTests: selfTests}
}
