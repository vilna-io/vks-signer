package qualification_test

import (
	"bytes"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/entrypoints/api"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/probetest"
)

const (
	processTimeout = 60 * time.Second
	pollTick       = 50 * time.Millisecond

	// apiLogin is the development login the API's grants are provisioned for.
	apiLogin = "signer_dev_api"
)

// TestSigtermStopsAServingAPIWithExitZero sends a real SIGTERM to an API process
// that is serving and reads what the process did: it exits 0, says it stopped on
// the signal, and reports nothing. The exit funnel decides by whether the run
// returned a failure, and the signal that stopped it is not one.
func TestSigtermStopsAServingAPIWithExitZero(t *testing.T) {
	t.Parallel()

	output, exit := stopServingAPI(t, buildBinary(t, "api"))

	require.Zero(t, exit, "output:\n%s", output)
	requireStopLogged(t, output)
	require.Contains(t, output, "process finished cleanly")
	require.NotContains(t, output, "process finished with error")
}

// TestSigtermWithAFailingCleanupExitsNonZero is the same stop with one cleanup
// that fails once every task has returned. The signal still stops the run, and
// the failure is what the funnel reports and exits 1 on: a cleanup that joins its
// error into the result is not hidden by the signal beside it.
func TestSigtermWithAFailingCleanupExitsNonZero(t *testing.T) {
	t.Parallel()

	output, exit := stopServingAPI(t, buildQualificationBinary(t, "api"), "--fail-at="+api.StageCleanup)

	require.Equal(t, 1, exit, "output:\n%s", output)
	requireStopLogged(t, output)
	require.Contains(t, output, "process finished with error")
	require.Contains(t, output, "the cleanup was made to fail")
}

// requireStopLogged asserts the stop is on record exactly once and names the
// signal, whichever of the group's two witnesses of it came first.
func requireStopLogged(t *testing.T, output string) {
	t.Helper()

	require.Equal(t, 1, strings.Count(output, `"message":"process stop requested"`), "the stop is logged once")
	require.Regexp(t, `"(signal|cause)":"[^"]*terminated`, output)
}

// stopServingAPI starts the API against a seeded database, waits until its
// readiness probe answers 200, sends SIGTERM and returns the process's output and
// exit code.
//
// The probe's port is chosen here and handed to the process, because a process
// that was started cannot be asked where it bound. Readiness is what the wait is
// for: a SIGTERM during the boot is a failed boot with its own outcome.
func stopServingAPI(t *testing.T, binary string, args ...string) (string, int) {
	t.Helper()

	health := freeAddress(t)

	var output lockedBuffer

	process := exec.CommandContext(t.Context(), binary, args...)
	process.Env = append(apiEnv(t), "HEALTH_PORT="+health[strings.LastIndex(health, ":")+1:])
	process.Stdout, process.Stderr = &output, &output
	require.NoError(t, process.Start())

	exited := make(chan struct{})

	go func() {
		defer close(exited)

		_ = process.Wait()
	}()

	t.Cleanup(func() {
		_ = process.Process.Kill()
		<-exited
	})

	client := probetest.Client()

	require.Eventually(t, func() bool {
		return probetest.Status(t.Context(), client, health, "/readyz") == http.StatusOK
	}, processTimeout, pollTick, "the API never became ready:\n%s", &output)

	require.NoError(t, process.Process.Signal(syscall.SIGTERM))

	select {
	case <-exited:
	case <-time.After(processTimeout):
		t.Fatalf("the API did not stop within %s of SIGTERM:\n%s", processTimeout, output.String())
	}

	return output.String(), process.ProcessState.ExitCode()
}

// buildQualificationBinary builds one cmd/ binary with the qualification tag, so
// its failpoints are compiled in and its --fail-at flag exists.
func buildQualificationBinary(t *testing.T, name string) string {
	t.Helper()

	return buildBinary(t, name, "qualification")
}

// buildBinary builds one cmd/ binary. The gofuzz tag is the one every Go
// invocation of this module carries (see mise.toml); a -tags flag given here
// replaces the one in GOFLAGS, so it is named again.
func buildBinary(t *testing.T, name string, tags ...string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	flag := "-tags=" + strings.Join(append([]string{"gofuzz"}, tags...), ",")
	build := exec.CommandContext(t.Context(), "go", "build", flag, "-o", path, "./cmd/"+name)
	build.Dir = filepath.Join("..", "..")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "go build %s ./cmd/%s: %s", flag, name, out)

	return path
}

// apiEnv is the API's whole environment, spelled out so nothing leaks in from the
// test process. The database already holds the identity the signer process would
// have written, which the API refuses to start without.
func apiEnv(t *testing.T) []string {
	t.Helper()

	database := pgtest.New(t, "../../database/postgres/migrations")
	dataDir := t.TempDir()
	seedIdentity(t, pgtest.DSNFor(t, database.AdminDSN, database.Name), dataDir)

	role, err := url.Parse(pgtest.DSNFor(t, database.AdminDSN, database.Name))
	require.NoError(t, err)

	role.User = url.UserPassword(apiLogin, apiLogin)

	return []string{
		"API_AUTH_ALLOWED_ORIGINS=https://signer.example",
		"API_DATABASE_URL=" + role.String(),
		"SIGNER_DATA_DIR=" + dataDir,
		"SIGNER_API_ADDRESS=127.0.0.1:0",
		"METRICS_PORT=0",
		"SIGNER_API_SHUTDOWN_DELAY=0s",
		"SIGNER_API_SHUTDOWN_TIMEOUT=5s",
	}
}

// seedIdentity does what the signer process does on a clean deployment, and only
// that: it writes the master key and the encrypted identity singleton, then
// closes its custody.
func seedIdentity(t *testing.T, databaseDSN, dataDir string) {
	t.Helper()

	// t.TempDir hands back a 0755 directory, and the protector refuses any mode
	// wider than 0700 for the directory holding the master key.
	require.NoError(t, os.Chmod(dataDir, 0o700))

	pool, err := pgxpool.New(t.Context(), databaseDSN)
	require.NoError(t, err)

	defer pool.Close()

	custodian, err := keyprotector.OpenSigner(t.Context(), dataDir,
		postgres.NewIdentityRepo(postgres.NewHandle(pool)))
	require.NoError(t, err)
	require.NoError(t, custodian.Close(t.Context()))
}

// lockedBuffer is a process's output that the test can read while the process is
// still writing it.
type lockedBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.data.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.data.String()
}

// freeAddress returns a loopback address nothing listens on at the moment.
func freeAddress(t *testing.T) string {
	t.Helper()

	var config net.ListenConfig

	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	return address
}
