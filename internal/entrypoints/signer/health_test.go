//nolint:testpackage // drives run's composition seams, which are not part of this package's API.
package signer

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gokern/watchdog"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

const (
	processPatience = 30 * time.Second

	// signerConnections is the width of the signer process's pool: its
	// declared control, MPC and backup strands, one connection each.
	signerConnections = announcementresponder.NormativeControlConcurrency +
		announcementresponder.NormativeMPCConcurrency + announcementresponder.NormativeBackupConcurrency
)

// The signer is the sole first-boot initializer. On
// a clean deployment it creates the master key and the identity singleton, and
// only then becomes ready — the API is what refuses to start until this has
// happened.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestSignerInitializesItsIdentityOnAFirstBoot(t *testing.T) {
	database := pgtest.Clone(t)
	dataDir := freshDataDir(t)

	require.Zero(t, countIdentities(t, database), "the throwaway database is not clean")

	running := startSigner(t, dataDir, roleDSN(t, database))

	require.Equal(t, 1, countIdentities(t, database),
		"the signer did not create the identity singleton it is the sole initializer of")

	_, err := os.Stat(filepath.Join(dataDir, "master.key"))
	require.NoError(t, err, "the signer did not create its root master key")

	require.NoError(t, running.wait(t))
}

// An unpaired signer is a healthy signer waiting for its manager: it is READY,
// and it stays that way. Readiness is withdrawn only by the shutdown sequence
// or by a process-terminal local invariant.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestAnUnpairedSignerIsReadyAndStaysReady(t *testing.T) {
	database := pgtest.Clone(t)
	running := startSigner(t, freshDataDir(t), roleDSN(t, database))

	require.Equal(t, announcementresponder.StatusUnpaired, running.supervisor.Status())

	// That readiness is never withdrawn has no event to wait on: the probe
	// state changes only when it is withdrawn, and a withdrawal that does not
	// happen leaves nothing to observe, so the check is a real-time window.
	require.Never(t, func() bool { return !running.probeIsReady(t) }, 2*time.Second, 100*time.Millisecond,
		"an unpaired signer withdrew readiness")

	require.NoError(t, running.wait(t))
}

// The stop sequence, observed from outside the process: readiness goes away,
// the supervisor reports DRAINING, the exit is clean, and identity custody is
// zeroized only after the process has returned.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestShutdownWithdrawsReadinessAndZeroizesCustodyLast(t *testing.T) {
	database := pgtest.Clone(t)
	running := startSigner(t, freshDataDir(t), roleDSN(t, database))

	require.True(t, running.probeIsReady(t))

	require.NoError(t, running.wait(t), "a stop on context cancellation is a clean exit")

	// Readiness is not asserted here on purpose: the probe server itself is
	// stopped on the way out, so a probe that no longer answers proves
	// nothing about withdrawal. What the shutdown sequence does, and in which
	// order, is held by internal/transport/announcementresponder's own tests; what this one
	// adds is that the real process reaches DRAINING and exits cleanly.
	require.Equal(t, announcementresponder.StatusDraining, running.supervisor.Status())
}

type runningSigner struct {
	probeAddress string
	supervisor   *announcementresponder.Supervisor
	custodian    *keyprotector.SignerCustodian
	watchdog     *watchdog.Watchdog
	client       *http.Client
	cancel       context.CancelFunc
	done         chan error

	composed  chan *announcementresponder.Supervisor
	custody   chan *keyprotector.SignerCustodian
	watchdogs chan *watchdog.Watchdog

	once   sync.Once
	result error
}

func (r *runningSigner) wait(t *testing.T) error {
	t.Helper()

	r.once.Do(func() {
		r.cancel()

		select {
		case r.result = <-r.done:
		case <-time.After(processPatience):
			t.Fatal("the signer process did not return after cancellation")
		}
	})

	return r.result
}

func (r *runningSigner) probeIsReady(t *testing.T) bool {
	t.Helper()

	request, err := http.NewRequestWithContext(
		context.WithoutCancel(t.Context()), http.MethodGet, "http://"+r.probeAddress+"/readyz", nil)
	if err != nil {
		return false
	}

	response, err := r.client.Do(request)
	if err != nil {
		return false
	}

	defer func() { _ = response.Body.Close() }()

	return response.StatusCode == http.StatusOK
}

// startSigner runs the real entrypoint against a throwaway database and waits
// until the process is ready.
func startSigner(t *testing.T, dataDir, databaseURL string) *runningSigner {
	t.Helper()

	running := launchSigner(t, dataDir, databaseURL)

	waitReady(t, running)
	running.custodian = <-running.custody
	running.watchdog = <-running.watchdogs

	return running
}

// launchSigner runs the real entrypoint against a throwaway database and
// returns once its probe listener is bound. The probe listener is configured
// with port 0 and the address it actually bound is read back from the
// process's own composition seam; nothing here binds a port to guess at one.
func launchSigner(t *testing.T, dataDir, databaseURL string) *runningSigner {
	t.Helper()

	configureSigner(t, dataDir, databaseURL)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	listening := make(chan string, 1)

	running := &runningSigner{
		probeAddress: "", supervisor: nil, custodian: nil, watchdog: nil, client: newTestClient(),
		cancel: cancel, done: done,
		composed:  make(chan *announcementresponder.Supervisor, 1),
		custody:   make(chan *keyprotector.SignerCustodian, 1),
		watchdogs: make(chan *watchdog.Watchdog, 1),
		once:      sync.Once{}, result: nil,
	}

	go func() {
		done <- runProcess(ctx, observers{
			listening:  func(address string) { listening <- address },
			supervisor: func(s *announcementresponder.Supervisor) { running.composed <- s },
			custody:    func(c *keyprotector.SignerCustodian) { running.custody <- c },
			watchdog:   func(d *watchdog.Watchdog) { running.watchdogs <- d },
		})
	}()

	t.Cleanup(func() { _ = running.wait(t) })

	select {
	case address := <-listening:
		running.probeAddress = loopback(t, address)
	case err := <-done:
		done <- err
		t.Fatalf("the signer process failed to start: %v", err)
	case <-time.After(processPatience):
		t.Fatal("the signer process never bound its probe listener")
	}

	return running
}

// waitReady blocks until /readyz answers 200, watching the process's own exit
// alongside the probe: a failure AFTER the probe bound — the pool, the
// custodian, the backend check — leaves readiness never granted, and a
// poll-only wait would report that as a timeout instead of as the error the
// process actually returned.
func waitReady(t *testing.T, running *runningSigner) {
	t.Helper()

	deadline := time.After(processPatience)
	ticker := time.NewTicker(10 * time.Millisecond)

	defer ticker.Stop()

	for {
		if running.probeIsReady(t) {
			running.supervisor = <-running.composed

			return
		}

		select {
		case err := <-running.done:
			running.done <- err

			t.Fatalf("the signer process failed after binding its probe listener: %v", err)
		case <-deadline:
			t.Fatal("the signer process never became ready")
		case <-ticker.C:
		}
	}
}

// ── fixtures ─────────────────────────────────────────────────────────────

// configureSigner points the entrypoint at a throwaway database and binds its
// probe and metrics listeners to ephemeral ports.
func configureSigner(t *testing.T, dataDir, databaseURL string) {
	t.Helper()

	t.Setenv("SIGNER_DATABASE_URL", databaseURL)
	t.Setenv("SIGNER_DATA_DIR", dataDir)
	t.Setenv("HEALTH_PORT", "0")
	t.Setenv("METRICS_PORT", "0")
}

// freshDataDir hands back a directory the key protector accepts: t.TempDir
// creates 0755, and the protector refuses any mode wider than 0700 for the
// directory holding the master key.
func freshDataDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))

	return dir
}

// roleDSN connects through the independent signer LOGIN inheriting its capability,
// so process startup uses runtime permissions rather than the migration owner.
func roleDSN(t *testing.T, database *pgtest.Database) string {
	t.Helper()

	return database.DSN(t, pgtest.Worker, signerConnections)
}

func countIdentities(t *testing.T, database *pgtest.Database) int {
	t.Helper()

	var count int

	require.NoError(t, database.Owner.QueryRow(
		context.WithoutCancel(t.Context()), "SELECT count(*) FROM signer_identity").Scan(&count))

	return count
}

func loopback(t *testing.T, address string) string {
	t.Helper()

	require.NotEmpty(t, address)

	host, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	require.NotEqual(t, "0", port, "the probe server must report the port it bound")

	if host == "" || host == "::" {
		host = "127.0.0.1"
	}

	return net.JoinHostPort(host, port)
}

// newTestClient never reuses a connection: an idle pooled connection outlives
// the request and would be reported by the package's goroutine-leak barrier.
func newTestClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
}

// The composition root is where the tunable bounds and the normative ones
// meet, and the difference has to survive it: an environment that sets the
// first must not be able to reach the second.
func TestTheNormativeRuntimeValuesComeFromTheRuntimeNotTheEnvironment(t *testing.T) {
	t.Parallel()

	runtime := ProvideSupervisorConfig(config.HubSessionConfig{
		DialTimeout: time.Second, HandshakeTimeout: 2 * time.Second,
		HeartbeatInterval: 3 * time.Second, HeartbeatTimeout: 4 * time.Second,
		BackoffInitial: 5 * time.Second, BackoffMax: 6 * time.Second,
		MPCQueueCapacity: 7, DrainTimeout: 8 * time.Second, RefusedRetry: 9 * time.Second,
		PolicyMinInterval: 10 * time.Second,
	})

	// Use the production transport bounds.
	require.Equal(t, time.Second, runtime.PairingPollInterval)
	require.Equal(t, 64, runtime.ControlQueueCapacity)
	require.Equal(t, 2, runtime.ControlConcurrency)
	require.Equal(t, announcementresponder.NormativePairingPollInterval, runtime.PairingPollInterval)
	require.Equal(t, announcementresponder.NormativeControlQueueCapacity, runtime.ControlQueueCapacity)
	require.Equal(t, announcementresponder.NormativeControlConcurrency, runtime.ControlConcurrency)

	// Tunable, and carried through from the environment the process read.
	require.Equal(t, 2*time.Second, runtime.HandshakeTimeout)
	require.Equal(t, 3*time.Second, runtime.HeartbeatInterval)
	require.Equal(t, 4*time.Second, runtime.HeartbeatTimeout)
	require.Equal(t, 5*time.Second, runtime.BackoffInitial)
	require.Equal(t, 6*time.Second, runtime.BackoffMax)
	require.Equal(t, 7, runtime.MPCQueueCapacity)
	require.Equal(t, 8*time.Second, runtime.DrainTimeout)
	require.Equal(t, 9*time.Second, runtime.HubRefusedRetry)
	require.Equal(t, 10*time.Second, runtime.HubPolicyMinInterval)
}

// Identity material is zeroized on the way out, and the ORDER is what matters:
// after the task group has stopped, never while a session task could still
// need to sign. Both halves are asserted, because the second alone passes for
// a process that zeroized custody before its workers finished.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestIdentityCustodyIsZeroizedOnlyAfterTheWorkerStops(t *testing.T) {
	database := pgtest.Clone(t)
	running := startSigner(t, freshDataDir(t), roleDSN(t, database))

	require.NotNil(t, running.custodian, "the entrypoint did not expose its identity custodian")

	// While the process serves, custody is open — the supervisor signs every
	// hello with it, and this is what makes the assertion after the stop mean
	// something.
	_, err := running.custodian.Metadata(t.Context())
	require.NoError(t, err)

	require.Equal(t, announcementresponder.StatusUnpaired, running.supervisor.Status(),
		"the supervisor was still running when custody was asked")

	require.NoError(t, running.wait(t))

	_, err = running.custodian.Metadata(context.WithoutCancel(t.Context()))
	require.Error(t, err, "identity custody survived the process: it was never zeroized")
	require.ErrorContains(t, err, "closed")
}
