package signer

import (
	"sync"
	"testing"

	"github.com/gokern/watchdog"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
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
	) *announcementresponder.Supervisor {
		close(reached)
		<-gate

		return previous(pool, custodian, session, track, hubTransport)
	}

	var once sync.Once

	release := func() { once.Do(func() { close(gate) }) }

	t.Cleanup(func() {
		release()

		wireGraph = previous
	})

	return reached, release
}
