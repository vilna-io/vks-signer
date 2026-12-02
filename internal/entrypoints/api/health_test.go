//nolint:testpackage // drives run's composition seams, which are not part of this package's API.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gokern/probez"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

const (
	apiLogin = "signer_dev_api"

	// routingDelayForTest is the drain window this test observes from the
	// outside: readiness has to be seen withdrawn AND the API has to be seen
	// still answering inside it, on a machine running the rest of the gate.
	routingDelayForTest = 2 * time.Second
)

// API never creates identity. Starting it on a
// clean deployment before the signer process has completed initialization is a
// named refusal, and — the half that matters — it leaves nothing behind: a
// second key pair minted here would be a share nobody can ever sign for.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestAPIRefusesToStartBeforeSignerInitializesIdentity(t *testing.T) {
	database := newTestDatabase(t)
	dataDir := t.TempDir()

	configureAPI(t, dataDir, database.roleDSN(t, apiLogin))

	err := Run(t.Context())

	require.ErrorIs(t, err, domainsigner.ErrIdentityNotInitialized)

	entries, readErr := os.ReadDir(dataDir)
	require.NoError(t, readErr)
	require.Empty(t, entries, "API created local key material: it must only ever load what signer wrote")
	require.Zero(t, database.countIdentities(t), "API inserted a signer identity")
}

// The whole lifecycle, observed from outside the process: the listener is
// bound before readiness is claimed, the manager API answers on /v1, and the
// stop sequence withdraws readiness FIRST and keeps answering through the
// routing delay — with identity custody still open, which is what makes the
// status projection answerable at all during the drain — and zeroizes that
// custody only once the process has returned.
//
//nolint:paralleltest // t.Setenv mutates the process environment; these tests stay serial.
func TestAPIBindsBeforeReadinessAndDrainsAfterWithdrawal(t *testing.T) {
	database := newTestDatabase(t)
	dataDir := t.TempDir()
	seedIdentity(t, database, dataDir)

	running := startAPI(t, dataDir, database.roleDSN(t, apiLogin))

	// Readiness has just turned 200. The business listener must already be
	// bound, on the first attempt: a poll here would hide the very ordering
	// this asserts.
	ready := running.get(t, running.apiURL("/v1/status"))
	require.Equal(t, http.StatusOK, ready.status)
	require.Equal(t, "ready", decodeState(t, ready.body))

	// Custody is open while the process serves — the projection above could
	// not have been answered otherwise, and the assertion after the drain
	// only means something because this one holds first.
	_, custodyErr := running.custodian.Metadata(t.Context())
	require.NoError(t, custodyErr)

	// So is the pending-enrollment holder: it has to accept a manager's token
	// for as long as this process answers.
	require.NotNil(t, running.attempt, "the entrypoint did not expose its pending-enrollment holder")
	require.False(t, running.attempt.Closed())

	running.cancel()

	require.Eventually(t, func() bool {
		return running.get(t, running.probeURL("/readyz")).status == http.StatusServiceUnavailable
	}, routingDelayForTest/2, routingDelayForTest/40,
		"readiness was not withdrawn while the API was still accepting")

	draining := running.get(t, running.apiURL("/v1/status"))
	require.Equal(t, http.StatusOK, draining.status,
		"the API stopped answering before the routing delay elapsed")
	require.Equal(t, "draining", decodeState(t, draining.body),
		"withdrawal is invisible to a manager: the status projection still reports ready")

	require.NoError(t, running.wait(t), "a stop on context cancellation is a clean exit")

	_, dialErr := dialAPI(t, running.apiAddress)
	require.Error(t, dialErr, "the listener is still open after the process returned")

	// Zeroization happens on the way out, after the HTTP task and its handlers
	// have stopped. Asked now, the same custodian the graph was composed with
	// refuses.
	_, custodyErr = running.custodian.Metadata(t.Context())
	require.Error(t, custodyErr, "identity custody survived the process: it was never zeroized")
	require.ErrorContains(t, custodyErr, "closed")

	// Shutdown also closes the pending-enrollment credential holder.
	require.True(t, running.attempt.Closed(),
		"the pending enrollment holder outlived the process")
}

type runningAPI struct {
	token        string
	apiAddress   string
	probeAddress string
	custodian    *keyprotector.APICustodian
	attempt      *pairingservice.Attempt
	client       *http.Client
	cancel       context.CancelFunc
	done         chan error

	once   sync.Once
	result error
}

func (r *runningAPI) apiURL(path string) string   { return "http://" + r.apiAddress + path }
func (r *runningAPI) probeURL(path string) string { return "http://" + r.probeAddress + path }

func (r *runningAPI) wait(t *testing.T) error {
	t.Helper()

	r.once.Do(func() {
		r.cancel()

		select {
		case r.result = <-r.done:
		case <-time.After(30 * time.Second):
			t.Fatal("the API process did not return after cancellation")
		}
	})

	return r.result
}

type httpResult struct {
	status int
	body   string
}

func (r *runningAPI) get(t *testing.T, target string) httpResult {
	t.Helper()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	require.NoError(t, err)

	if r.token != "" {
		request.Header.Set("Authorization", "Bearer "+r.token)
	}
	response, err := r.client.Do(request)
	require.NoError(t, err)

	defer func() { require.NoError(t, response.Body.Close()) }()

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	return httpResult{status: response.StatusCode, body: string(body)}
}

// startAPI runs the real entrypoint against a throwaway database. Both
// listeners are configured with port 0 and the addresses they actually bound
// are read back — the API's from run's own composition seam, the probe
// server's from probez, which resolves it after listening. Nothing here binds
// a port to guess at one.
func startAPI(t *testing.T, dataDir, databaseURL string) *runningAPI {
	t.Helper()

	configureAPI(t, dataDir, databaseURL)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	listening := make(chan net.Addr, 1)

	running := &runningAPI{
		apiAddress:   "",
		probeAddress: "",
		custodian:    nil,
		attempt:      nil,
		client:       newTestClient(),
		cancel:       cancel,
		done:         done,
		once:         sync.Once{},
		result:       nil,
	}

	custody := make(chan *keyprotector.APICustodian, 1)
	holder := make(chan *pairingservice.Attempt, 1)

	go func() {
		done <- runProcess(ctx, observers{
			listening: func(address net.Addr) { listening <- address },
			custody:   func(c *keyprotector.APICustodian) { custody <- c },
			pairing:   func(a *pairingservice.Attempt) { holder <- a },
		})
	}()

	t.Cleanup(func() { _ = running.wait(t) })

	select {
	case address := <-listening:
		running.apiAddress = address.String()
		running.custodian = <-custody
		running.attempt = <-holder
	case err := <-done:
		done <- err
		t.Fatalf("the API process failed to start: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the API process never bound its listener")
	}

	running.probeAddress = probeAddress(t)
	waitReady(t, running)
	running.activateOwner(t, dataDir)

	return running
}

// probeAddress reads back the ephemeral port probez resolved for itself. The
// probe server is a package-level singleton inside this same process, which is
// why the test can ask it rather than choosing a port for it.
func probeAddress(t *testing.T) string {
	t.Helper()

	address := probez.Addr()
	require.NotEmpty(t, address)

	host, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	require.NotEqual(t, "0", port, "the probe server must report the port it bound")

	if host == "" || host == "::" {
		host = "127.0.0.1"
	}

	return net.JoinHostPort(host, port)
}

// waitReady blocks until /readyz answers 200.
//
// It watches the process's own exit alongside the probe rather than polling
// alone: a failure AFTER the listener bound — the pool, the custodian, Wire —
// leaves readiness never granted, and a poll-only wait would report that as a
// thirty-second timeout instead of as the error the process actually returned.
func waitReady(t *testing.T, running *runningAPI) {
	t.Helper()

	deadline := time.After(30 * time.Second)
	tick := time.NewTicker(10 * time.Millisecond)

	defer tick.Stop()

	for {
		if probeIsReady(t, running) {
			return
		}

		select {
		case err := <-running.done:
			// Put it back: wait() is the one that reports the exit, and it
			// reads the same buffered channel.
			running.done <- err

			t.Fatalf("the API process failed after binding its listener: %v", err)
		case <-deadline:
			t.Fatal("the API process never became ready")
		case <-tick.C:
		}
	}
}

// probeIsReady reports whether /readyz answers 200 right now.
func probeIsReady(t *testing.T, running *runningAPI) bool {
	t.Helper()

	request, err := http.NewRequestWithContext(
		t.Context(), http.MethodGet, running.probeURL("/readyz"), nil)
	if err != nil {
		return false
	}

	response, err := running.client.Do(request)
	if err != nil {
		return false
	}

	defer func() { _ = response.Body.Close() }()

	return response.StatusCode == http.StatusOK
}

func configureAPI(t *testing.T, dataDir, databaseURL string) {
	t.Helper()

	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", databaseURL)
	t.Setenv("SIGNER_DATA_DIR", dataDir)
	t.Setenv("SIGNER_API_ADDRESS", "127.0.0.1:0")
	t.Setenv("HEALTH_PORT", "0")
	t.Setenv("METRICS_PORT", "0")
	t.Setenv("SIGNER_API_SHUTDOWN_DELAY", routingDelayForTest.String())
	t.Setenv("SIGNER_API_SHUTDOWN_TIMEOUT", "5s")
}

func decodeState(t *testing.T, body string) string {
	t.Helper()

	var envelope statusEnvelope

	require.NoError(t, json.Unmarshal([]byte(body), &envelope))

	return envelope.Item.State
}

// statusItem is the one field of the status projection this package reads.
type statusItem struct {
	State string `json:"state"`
}

type statusEnvelope struct {
	Item statusItem `json:"item"`
}

// ── fixtures ─────────────────────────────────────────────────────────────

// seedIdentity does what the signer process does on a clean deployment, and
// only that: it writes the master key and the encrypted identity singleton,
// then closes its custody. API loads what this left behind.
func seedIdentity(t *testing.T, database *testDatabase, dataDir string) {
	t.Helper()

	// t.TempDir hands back a 0755 directory, and the protector refuses any
	// mode wider than 0700 for the directory holding the master key.
	require.NoError(t, os.Chmod(dataDir, 0o700))

	pool, err := pgxpool.New(t.Context(), database.databaseDSN)
	require.NoError(t, err)

	defer pool.Close()

	custodian, err := keyprotector.OpenSigner(t.Context(), dataDir,
		postgres.NewIdentityRepo(postgres.NewDatabase(pool)))
	require.NoError(t, err)

	metadata, err := custodian.Metadata(t.Context())
	require.NoError(t, err)
	require.False(t, metadata.SignerID.IsZero())
	require.Equal(t, ids.PartyName(metadata.SignerID), metadata.PartyName)

	require.NoError(t, custodian.Close(t.Context()))
}

type testDatabase struct {
	adminDSN    string
	databaseDSN string
}

func (d *testDatabase) roleDSN(t *testing.T, role string) string {
	t.Helper()

	dsn, err := url.Parse(d.databaseDSN)
	require.NoError(t, err)
	dsn.User = url.UserPassword(role, role)
	query := dsn.Query()
	query.Set("default_query_exec_mode", "exec")
	dsn.RawQuery = query.Encode()

	return dsn.String()
}

func (d *testDatabase) countIdentities(t *testing.T) int {
	t.Helper()

	conn, err := pgx.Connect(t.Context(), d.databaseDSN)
	require.NoError(t, err)

	defer func() { require.NoError(t, conn.Close(context.WithoutCancel(t.Context()))) }()

	var count int
	require.NoError(t, conn.QueryRow(t.Context(), "SELECT count(*) FROM signer_identity").Scan(&count))

	return count
}

// newTestDatabase provisions a throwaway database and applies the clean
// migration stream to it after provisioning separate capability and LOGIN fixtures.
func newTestDatabase(t *testing.T) *testDatabase {
	t.Helper()

	database := pgtest.New(t, "../../../database/postgres/migrations")

	return &testDatabase{adminDSN: database.AdminDSN, databaseDSN: pgtest.DSNFor(t, database.AdminDSN, database.Name)}
}

// ── sockets ──────────────────────────────────────────────────────────────

func dialAPI(t *testing.T, address string) (net.Conn, error) {
	t.Helper()

	dialer := net.Dialer{Timeout: time.Second}

	return dialer.DialContext(t.Context(), "tcp", address)
}

// newTestClient never reuses a connection: an idle pooled connection outlives
// the request and would be reported by the package's goroutine-leak barrier.
func newTestClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
}

func (r *runningAPI) activateOwner(t *testing.T, dataDir string) {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(dataDir, "owner-credentials.txt"))
	require.NoError(t, err)
	temporary := ""
	for line := range strings.SplitSeq(string(content), "\n") {
		if after, ok := strings.CutPrefix(line, "password: "); ok {
			temporary = after
		}
	}
	require.NotEmpty(t, temporary)
	call := func(path string, input map[string]string) string {
		encoded, marshalErr := json.Marshal(input)
		require.NoError(t, marshalErr)
		request, requestErr := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			r.apiURL(path),
			bytes.NewReader(encoded),
		)
		require.NoError(t, requestErr)
		request.Header.Set("Content-Type", "application/json")
		if r.token != "" {
			request.Header.Set("Authorization", "Bearer "+r.token)
		}
		response, doErr := r.client.Do(request)
		require.NoError(t, doErr)
		defer response.Body.Close()
		require.Contains(t, []int{200, 201}, response.StatusCode)
		var value healthIssuedResponse
		require.NoError(t, json.NewDecoder(response.Body).Decode(&value))

		return value.Item.Token
	}
	r.token = call("/v1/sessions", map[string]string{"login": "owner", "password": temporary})
	r.token = call("/v1/sessions/current/actions/activate", map[string]string{"password": "permanent-health-password"})
}

type healthIssuedResponse struct {
	Item healthIssuedItem `json:"item"`
}
type healthIssuedItem struct {
	Token string `json:"token"`
}
