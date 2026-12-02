//nolint:testpackage // shares the package of the white-box tests in this directory.
package bootstrap

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
)

// routingDelayForTest is the drain window observed from the inside. It is
// sized for the machine rather than for a deployment: the test has to observe
// the withdrawal AND dial the listener inside the window, on a machine where
// the rest of the gate competes for the same cores.
const routingDelayForTest = time.Second

// Two of the three socket windows are configuration, not constants buried in
// this package: a value distinct from every default is what proves each one
// arrives from SignerAPIConfig rather than from net/http's own fallbacks. The
// idle window matters most — leaving it zero is not an open window, net/http
// then reuses ReadTimeout for it. The third, WriteTimeout, is deliberately
// NOT one of them: it is derived from requestTimeout so no configured
// pair can contradict the request budget it must outlast.
func TestNewHTTPServerTakesEverySocketWindowFromConfiguration(t *testing.T) {
	t.Parallel()

	const requestTimeout = 7 * time.Second

	server := NewHTTPServer(http.NotFoundHandler(), config.SignerAPIConfig{
		Address:     "127.0.0.1:8080",
		ReadTimeout: 3 * time.Second,
		IdleTimeout: 90 * time.Second,
	}, requestTimeout)

	require.Equal(t, "127.0.0.1:8080", server.Addr)
	require.Equal(t, 3*time.Second, server.ReadTimeout)
	require.Equal(t, requestTimeout+writeMargin, server.WriteTimeout)
	require.Equal(t, 90*time.Second, server.IdleTimeout)
	require.NotEqual(t, server.ReadTimeout, server.IdleTimeout,
		"the idle window must not be net/http's fallback to ReadTimeout")
	require.NotEqual(t, requestTimeout, server.WriteTimeout,
		"WriteTimeout must be the request budget PLUS the write margin, not the budget itself")
}

// a drain at least as long as the longest a request may legitimately
// take must not warn.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestWarnIfDrainCutsRequestsIsSilentWhenTheDrainCoversTheLongestRequest(t *testing.T) {
	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	const requestTimeout = 10 * time.Second

	WarnIfDrainCutsRequests(requestTimeout, longestRequest(requestTimeout))

	require.Empty(t, out.String(), "a drain that exactly covers the longest request must not warn")
}

// Warn when the shutdown budget can cut off requests still within their deadline.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestWarnIfDrainCutsRequestsWarnsWhenTheDrainIsShorterThanTheLongestRequest(t *testing.T) {
	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	const requestTimeout = 30 * time.Second

	shutdownTimeout := longestRequest(requestTimeout) - time.Second

	WarnIfDrainCutsRequests(requestTimeout, shutdownTimeout)

	line := out.String()
	require.Contains(t, line, "\"level\":\"warn\"")
	require.Contains(t, line, "graceful shutdown is shorter than a request's own budget")
	require.Contains(t, line, "\"shutdown_timeout\"")
	require.Contains(t, line, "\"request_timeout\"")
	require.Contains(t, line, "\"longest_request\"")
}

// The shipped request budget must fit within the shipped drain window.
//
//nolint:paralleltest // t.Setenv changes process-wide state.
func TestTheShippedRequestBudgetFitsInsideTheDrainWindow(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@localhost/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

	cfg, err := config.Load[config.APIEnv]()
	require.NoError(t, err)

	require.GreaterOrEqual(t, cfg.SignerAPI.ShutdownTimeout, longestRequest(cfg.HTTP.RequestTimeout),
		"the shipped graceful drain must outlast the longest permitted request")
}

// Port 0 is answered rather than guessed: the caller learns the bound address
// from the task instead of binding a probe socket, releasing it and hoping
// nothing else took the port in between.
func TestHTTPServerTaskReportsTheAddressItBound(t *testing.T) {
	t.Parallel()

	server := &http.Server{Addr: "127.0.0.1:0", Handler: okHandler(), ReadHeaderTimeout: time.Second}

	serverTask, address, err := HTTPServerTask("test", server, time.Second, 0, func() {})
	require.NoError(t, err)

	// The task is run rather than merely built: a task that is never run
	// never closes the listener it bound, and never releases the handler
	// context it opened. Running it under a task group whose cleanup cancels is
	// what makes this test close what the call under test created.
	runInBackground(t, serverTask)

	require.NotNil(t, address)
	require.NotEqual(t, "127.0.0.1:0", address.String(), "an ephemeral port must be reported as the one bound")

	_, port, splitErr := net.SplitHostPort(address.String())
	require.NoError(t, splitErr)
	require.NotEqual(t, "0", port)

	conn, dialErr := dial(t, address.String())
	require.NoError(t, dialErr, "the reported address is not the one that is listening")
	require.NoError(t, conn.Close())
}

// net/http documents a nil Handler as "serve DefaultServeMux". This task
// installs its own counting wrapper over that field before Serve ever reads
// it, so the fallback has to be spelled in the wrapper — otherwise the first
// request calls ServeHTTP on a nil interface and the connection dies on a
// recovered panic instead of answering.
func TestHTTPServerTaskServesTheDefaultMuxWhenNoHandlerIsSet(t *testing.T) {
	t.Parallel()

	server := &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Second}

	serverTask, address, err := HTTPServerTask("test", server, time.Second, 0, func() {})
	require.NoError(t, err)

	runInBackground(t, serverTask)
	requireServing(t, address.String())

	request, err := http.NewRequestWithContext(
		t.Context(), http.MethodGet, "http://"+address.String()+"/nothing-is-registered-here", nil)
	require.NoError(t, err)

	response, err := newTestClient().Do(request)
	require.NoError(t, err, "the request died instead of being answered")

	defer func() { require.NoError(t, response.Body.Close()) }()

	require.Equal(t, http.StatusNotFound, response.StatusCode,
		"an unregistered path must reach DefaultServeMux's own 404")
}

// The bind is synchronous, and that is what lets a caller claim readiness
// after this function returns: a port already taken is this call's error, not
// something a goroutine discovers later with readiness already granted.
func TestHTTPServerTaskRefusesAnAddressAlreadyInUse(t *testing.T) {
	t.Parallel()

	var listenConfig net.ListenConfig

	held, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	defer func() { require.NoError(t, held.Close()) }()

	server := &http.Server{Addr: held.Addr().String(), ReadHeaderTimeout: time.Second}

	_, address, err := HTTPServerTask("test", server, time.Second, 0, func() {})

	require.ErrorIs(t, err, syscall.EADDRINUSE)
	require.Nil(t, address)
}

// Withdraw readiness while the listener still accepts, preserve the routing delay,
// then close the listener. Checking only one event would miss an ordering error.
func TestHTTPServerTaskWithdrawsReadinessBeforeClosing(t *testing.T) {
	t.Parallel()

	server := &http.Server{Addr: "127.0.0.1:0", Handler: okHandler(), ReadHeaderTimeout: time.Second}
	withdrawn := make(chan struct{})

	serverTask, address, err := HTTPServerTask("test", server, time.Second, routingDelayForTest,
		func() { close(withdrawn) })
	require.NoError(t, err)

	trigger := make(chan struct{})

	tasks := taskgroup.New()
	tasks.Add(serverTask)
	tasks.AddFunc(func(context.Context) error {
		<-trigger

		return nil
	})

	interrupted := make(chan struct{})

	go func() {
		defer close(interrupted)

		_ = tasks.Run(t.Context())
	}()

	requireServing(t, address.String())

	started := time.Now()
	close(trigger)

	select {
	case <-withdrawn:
	case <-time.After(routingDelayForTest / 2):
		t.Fatal("readiness was not withdrawn while the server was still accepting")
	}

	conn, err := dial(t, address.String())
	require.NoError(t, err, "the listener closed before the routing delay elapsed: "+
		"connections still being routed here are refused, which is a burst of failures on every stop")
	require.NoError(t, conn.Close())

	<-interrupted

	require.GreaterOrEqual(t, time.Since(started), routingDelayForTest,
		"the listener closed before the configured routing delay was spent in full")

	_, err = dial(t, address.String())
	require.Error(t, err, "the listener is still open after the interrupt returned")
}

// A handler that outlives the drain deadline must not outlive the task: the
// task group runs the caller's deferred cleanup — a closed pool, a zeroized key
// custodian — the moment every task has returned, and a request still running
// then would reach a torn-down process.
//
// The handler here blocks on its own request context, which net/http's
// Shutdown never cancels; only the task's forced close does.
func TestHTTPServerTaskLeavesNoHandlerRunningAfterItReturns(t *testing.T) {
	t.Parallel()

	const drainBound = 200 * time.Millisecond

	var (
		entered  = make(chan struct{})
		finished atomic.Bool
	)

	server := &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Second}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()

		// Unwinding is not instantaneous, and this is what makes the bounded
		// wait observable: without it the task would return while this
		// goroutine was still on its way out, and the assertion below would
		// pass or fail on scheduler luck.
		time.Sleep(50 * time.Millisecond)

		finished.Store(true)
		w.WriteHeader(http.StatusOK)
	})

	elapsed, _ := runUntilStopped(t, server, drainBound, entered)

	require.True(t, finished.Load(),
		"a request was still running after the task returned: the drain did not unwind it")
	require.Less(t, elapsed, 5*drainBound+forceCloseGrace,
		"the drain is not bounded by the configured shutdown timeout")
}

// The same ceiling, against the worse handler: one that ignores cancellation
// entirely. The task still returns inside the drain bound plus the forced
// close grace, rather than waiting for a request that never ends.
func TestHTTPServerTaskBoundsTheDrain(t *testing.T) {
	t.Parallel()

	const drainBound = 200 * time.Millisecond

	var (
		entered = make(chan struct{})
		release = make(chan struct{})
	)

	server := &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Second}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusOK)
	})

	elapsed, outcome := runUntilStopped(t, server, drainBound, entered)

	// The connection is severed rather than left hanging: net/http's Shutdown
	// abandons a request it could not drain but keeps its socket, so a client
	// would wait on an answer this process will never write. Only Close ends
	// it, and this is what says Close was reached.
	select {
	case got := <-outcome:
		require.Error(t, got.err, "the client is still waiting on a connection the process abandoned")
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the abandoned request was never severed: the forced close did not run")
	}

	close(release)

	require.Less(t, elapsed, 5*drainBound+forceCloseGrace,
		"the drain waited on a request that never finishes: the shutdown bound was not applied")
}

// clientOutcome is what the abandoned request in runUntilStopped ended as.
type clientOutcome struct {
	status int
	err    error
}

// runUntilStopped serves server inside a task group, waits for a request to
// reach the handler, cancels the task group and returns how long the stop took.
func runUntilStopped(
	t *testing.T,
	server *http.Server,
	drainBound time.Duration,
	entered <-chan struct{},
) (time.Duration, <-chan clientOutcome) {
	t.Helper()

	serverTask, address, err := HTTPServerTask("test", server, drainBound, 0, func() {})
	require.NoError(t, err)

	tasks := taskgroup.New()
	tasks.Add(serverTask)

	stopped := make(chan struct{})
	runContext, cancel := context.WithCancel(t.Context())

	go func() {
		defer close(stopped)

		_ = tasks.Run(runContext)
	}()

	outcome := make(chan clientOutcome, 1)

	go func() {
		request, requestErr := http.NewRequestWithContext(
			context.WithoutCancel(t.Context()), http.MethodGet, "http://"+address.String()+"/", nil)
		if requestErr != nil {
			outcome <- clientOutcome{status: 0, err: requestErr}

			return
		}

		response, doErr := newTestClient().Do(request)
		if doErr != nil {
			outcome <- clientOutcome{status: 0, err: doErr}

			return
		}

		defer func() { _ = response.Body.Close() }()

		outcome <- clientOutcome{status: response.StatusCode, err: nil}
	}()

	select {
	case <-entered:
	case <-time.After(30 * time.Second):
		t.Fatal("the request never reached the handler")
	}

	started := time.Now()
	cancel()

	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		t.Fatal("the task group never returned")
	}

	return time.Since(started), outcome
}

// runInBackground serves task inside a task group and stops it at cleanup. It
// exists so a test that only inspects what HTTPServerTask returned still
// closes the listener and the handler context the call opened.
func runInBackground(t *testing.T, task taskgroup.Task) {
	t.Helper()

	tasks := taskgroup.New()
	tasks.Add(task)

	stopped := make(chan struct{})
	runContext, cancel := context.WithCancel(t.Context())

	go func() {
		defer close(stopped)

		_ = tasks.Run(runContext)
	}()

	t.Cleanup(func() {
		cancel()

		select {
		case <-stopped:
		case <-time.After(30 * time.Second):
			t.Error("the task group never returned")
		}
	})
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

func requireServing(t *testing.T, address string) {
	t.Helper()

	require.Eventually(t, func() bool {
		conn, err := dial(t, address)
		if err != nil {
			return false
		}

		return conn.Close() == nil
	}, routingDelayForTest, routingDelayForTest/50, "the server never began accepting")
}

func dial(tb testing.TB, address string) (net.Conn, error) {
	tb.Helper()

	dialer := net.Dialer{Timeout: time.Second}

	return dialer.DialContext(tb.Context(), "tcp", address)
}

// newTestClient never reuses a connection: an idle pooled connection outlives
// the request and would be reported by the package's goroutine-leak barrier.
func newTestClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
}
