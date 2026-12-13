//nolint:testpackage // exercises the exit funnel and its bounded SDK wait.
package bootstrap

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/secret"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/report"
	"github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

type reporterLogBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *reporterLogBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buffer.Write(data)
}
func (b *reporterLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buffer.String()
}

//nolint:paralleltest // owns stock reporter configuration and the global logger.
func TestBlockedReporterPreservesRecoveryLogsAndBoundedExit(t *testing.T) {
	var logs reporterLogBuffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	entered := make(chan struct{})
	release := make(chan struct{})
	completed := make(chan struct{})
	var releaseOnce sync.Once
	var requests atomic.Int64
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			defer close(completed)
			close(entered)
			<-release
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	require.NoError(t, InitReporter(
		config.ReporterConfig{
			DSN:         secret.Value(sink.URL[:7] + "fixture@" + sink.URL[7:] + "/1"),
			Environment: "development",
			SampleRate:  1,
		},
		"api",
	))
	client := sentry.CurrentHub().Client()
	client.Options().HTTPClient.Timeout = 30 * time.Second
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(release) })
		client.Close()
		sentry.CurrentHub().BindClient(nil)
		sink.Close()
		log.Logger = previous
	})
	response := httptest.NewRecorder()
	barrier, err := middleware.Recovery()
	require.NoError(t, err)
	barrier(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("blocked reporter panic") })).
		ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), "GET", "/blocked", nil))
	require.Equal(t, 500, response.Code, "recovery must answer while async delivery cannot finish")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("stock asynchronous delivery did not enter the controlled sink")
	}
	reports := 1001
	submitted := make(chan struct{})
	go func() {
		defer close(submitted)
		for range reports {
			report.Error(t.Context(), errors.New("overflow failure"), "primary overflow log")
		}
	}()
	select {
	case <-submitted:
	case <-time.After(3 * time.Second):
		t.Fatal("reporting blocked after stock queue filled")
	}
	require.Equal(t, reports, strings.Count(logs.String(), "primary overflow log"))
	require.Contains(t, logs.String(), "queue full")
	started := time.Now()
	require.False(t, reportShutdown(nil))
	elapsed := time.Since(started)
	require.GreaterOrEqual(t, elapsed, 5*time.Second)
	require.Less(t, elapsed, 6*time.Second, "exit wait must remain bounded despite blocked SDK delivery")
	require.Contains(t, logs.String(), "flush timed out")
	releaseOnce.Do(func() { close(release) })
	select {
	case <-completed:
	case <-time.After(5 * time.Second):
		t.Fatal("released sink handler did not finish")
	}
}

//nolint:paralleltest // switches stock reporting off while observing its real HTTP boundary.
func TestMissingReporterDSNDoesNotDeliver(t *testing.T) {
	deliveries := configureReporterSink(t)
	require.NoError(t, InitReporter(config.ReporterConfig{Environment: "development"}, "api"))
	require.False(t, reportShutdown(nil))
	require.True(t, reportShutdown(errors.New("disabled failure")))
	require.Empty(t, deliveries)
}

//nolint:paralleltest // owns stock reporter and logger configuration through failed delivery.
func TestFailedReporterDeliveryDoesNotPrintPayloadOrToken(t *testing.T) {
	var logs reporterLogBuffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	var attempts atomic.Int64
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	require.NoError(t, InitReporter(
		config.ReporterConfig{
			DSN:         secret.Value(sink.URL[:7] + "TOKEN_SECRET_NEVER_LOG@" + sink.URL[7:] + "/1"),
			Environment: "development",
			SampleRate:  1,
		},
		"CUSTOM_PAYLOAD_SECRET_NEVER_LOG",
	))
	client := sentry.CurrentHub().Client()
	t.Cleanup(func() {
		client.Close()
		sentry.CurrentHub().BindClient(nil)
		sink.Close()
		log.Logger = previous
	})
	require.True(t, reportShutdown(errors.New("delivery failure")))
	require.Positive(t, attempts.Load(), "the failing HTTP transport must actually be exercised")
	require.Contains(t, logs.String(), "delivery failure", "the original primary log must remain")
	require.Contains(
		t,
		logs.String(),
		"error reporter delivery failed",
		"failed SDK delivery must produce safe diagnostics",
	)
	require.NotContains(t, logs.String(), "TOKEN_SECRET_NEVER_LOG")
	require.NotContains(t, logs.String(), "CUSTOM_PAYLOAD_SECRET_NEVER_LOG")
	require.NotContains(t, logs.String(), "access_token")
}

//nolint:paralleltest // verifies the reporter's ownership of the configured logger.
func TestReporterDiagnosticsKeepInitializationLogger(t *testing.T) {
	var initial, replacement reporterLogBuffer
	previous := log.Logger
	log.Logger = zerolog.New(&initial)
	require.NoError(t, InitReporter(config.ReporterConfig{
		DSN:         secret.Value("http://fixture@example.invalid/1"),
		Environment: "development",
		SampleRate:  1,
	}, "api"))
	client := sentry.CurrentHub().Client()
	t.Cleanup(func() {
		client.Close()
		sentry.CurrentHub().BindClient(nil)
		log.Logger = previous
	})

	log.Logger = zerolog.New(&replacement)
	_, err := client.Options().DebugWriter.Write([]byte("There was an issue with sending an event: DELIVERY_SECRET"))
	require.NoError(t, err)
	require.Contains(t, initial.String(), "error reporter delivery failed")
	require.Empty(t, replacement.String(), "an old SDK worker must not use a replacement process logger")
	require.NotContains(t, initial.String(), "DELIVERY_SECRET")
}

// The client's own refusal is the boot error: the SDK says why it refused the
// destination, and scrubbing a DSN from a log line belongs to the sink.
//
//nolint:paralleltest // initializes the process-wide SDK hub
func TestInitReporterRefusalKeepsTheClientError(t *testing.T) {
	previous := sentry.CurrentHub().Client()
	t.Cleanup(func() { sentry.CurrentHub().BindClient(previous) })

	err := InitReporter(config.ReporterConfig{DSN: secret.Value("https://pub:key@ho st/1"), SampleRate: 1}, "api")

	require.ErrorContains(t, err, "init error reporting client")
	require.ErrorContains(t, err, "invalid url", "the SDK's own reason is in the boot error")
}
