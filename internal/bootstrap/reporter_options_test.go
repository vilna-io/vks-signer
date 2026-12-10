//nolint:testpackage // clientOptions and the bridge are unexported, like the rest of this package's white-box tests.
package bootstrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/secret"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/report"
)

// The client is built from one option set, and what it leaves out is as much of
// the contract as what it sets: no payload hook that edits an error value, no
// request or user collection, no sentry tracing pipeline beside OpenTelemetry's.
// Every field the options set is checked and cleared, and what remains must be the
// zero value, so a field added later fails here before it ships.
func TestClientOptionsAreTheCanonicalSet(t *testing.T) {
	t.Parallel()

	cfg := config.ReporterConfig{
		DSN:         secret.Value("https://key@collector.invalid/1"),
		Environment: "staging",
		SampleRate:  0.25,
	}

	opts := clientOptions(cfg, "signer")
	info := appinfo.Current()

	require.Equal(t, "https://key@collector.invalid/1", opts.Dsn)
	require.Equal(t, "staging", opts.Environment)
	require.Equal(t, info.Version, opts.Release)
	require.Equal(
		t,
		map[string]string{"binary": "signer", "commit": info.Commit, "build_time": info.BuildTime},
		opts.Tags,
	)
	require.InDelta(t, 0.25, opts.SampleRate, 0)
	require.Equal(t, reporterHTTPTimeout, opts.HTTPClient.Timeout)
	require.True(t, opts.DisableTelemetryBuffer, "the legacy transport keeps the five-second flush bound")
	require.True(t, opts.Debug, "the client's own diagnostics are the only signal of a failed delivery")
	require.IsType(t, reporterDiagnostics{}, opts.DebugWriter)
	require.False(t, opts.EnableTracing)

	// The one hook edits the host name and nothing else, and no error value.
	event := &sentry.Event{
		ServerName: "operator-host-1",
		Message:    "kept",
		Exception:  []sentry.Exception{{Type: "T", Value: "kept value"}},
		Request:    &sentry.Request{URL: "http://kept.invalid/"},
		User:       sentry.User{ID: "kept"},
	}
	got := opts.BeforeSend(event, nil)

	require.Same(t, event, got)
	require.Empty(t, got.ServerName)
	require.Equal(t, "kept", got.Message)
	require.Equal(t, "kept value", got.Exception[0].Value)
	require.Equal(t, "http://kept.invalid/", got.Request.URL)
	require.Equal(t, "kept", got.User.ID)

	rest := opts
	rest.Dsn, rest.Environment, rest.Release, rest.Tags, rest.SampleRate = "", "", "", nil, 0
	rest.HTTPClient, rest.DisableTelemetryBuffer, rest.Debug, rest.DebugWriter = nil, false, false, nil
	rest.BeforeSend = nil

	var zero sentry.ClientOptions

	require.Equal(t, zero, rest, "an option the set does not name is set")
}

// A report names the span the call site was standing in, so a tracker entry and a
// trace can be joined, and carries the call site's text as context; without a valid
// span it carries no tags at all, never half a correlation.
//
//nolint:paralleltest // owns the process-wide reporter.
func TestReportCarriesTheTraceAndTheCallSiteText(t *testing.T) {
	deliveries := make(chan []byte, 4)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			deliveries <- body
		}

		w.WriteHeader(http.StatusOK)
	}))

	require.NoError(t, InitReporter(config.ReporterConfig{
		DSN:         secret.Value(sink.URL[:7] + "fixture@" + sink.URL[7:] + "/1"),
		Environment: "development",
		SampleRate:  1,
	}, "signer"))

	client := sentry.CurrentHub().Client()

	t.Cleanup(func() {
		client.Close()
		sentry.CurrentHub().BindClient(nil)
		sink.Close()
	})

	spanContext := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    trace.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		SpanID:     trace.SpanID{1, 2, 3, 4, 5, 6, 7, 8},
		TraceFlags: trace.FlagsSampled,
	})

	report.Error(trace.ContextWithSpanContext(t.Context(), spanContext), errors.New("traced failure"), "call site text")
	report.Error(t.Context(), errors.New("untraced failure"), "other call site text")
	require.True(t, client.Flush(5*time.Second))
	require.Len(t, deliveries, 2)

	for range 2 {
		var event struct {
			Tags     map[string]string `json:"tags"`
			Contexts map[string]any    `json:"contexts"`
		}

		body := <-deliveries
		require.NoError(t, json.Unmarshal(bytes.Split(body, []byte("\n"))[2], &event))

		if bytes.Contains(body, []byte("traced failure")) && !bytes.Contains(body, []byte("untraced failure")) {
			require.Equal(t, "0102030405060708090a0b0c0d0e0f10", event.Tags["trace_id"])
			require.Equal(t, "0102030405060708", event.Tags["span_id"])
			require.Equal(t, map[string]any{"message": "call site text"}, event.Contexts["report"])

			continue
		}

		require.NotContains(t, event.Tags, "trace_id")
		require.NotContains(t, event.Tags, "span_id")
		require.Equal(t, map[string]any{"message": "other call site text"}, event.Contexts["report"])
	}
}

// serviceMetricPrefix is the literal the exposed names are built from, and it
// agrees with the product name in the character set a metric name allows.
func TestServiceMetricPrefixIsTheProductName(t *testing.T) {
	t.Parallel()

	require.Equal(t, "vks_signer", serviceMetricPrefix)
	require.Equal(t, "vks-signer", appinfo.Name)
}

// A zero sample rate is "off" and not the client's reading of 0.0 as "all": with a
// destination and a rate of 0 no client is bound, and the line says so with the
// environment; an empty destination says the same.
//
//nolint:paralleltest // owns the process-wide reporter and logger.
func TestInitReporterBindsNoClientWhenReportingIsOff(t *testing.T) {
	cases := map[string]config.ReporterConfig{
		"a destination and a rate of zero": {
			DSN: secret.Value("https://key@collector.invalid/1"), Environment: "staging", SampleRate: 0,
		},
		"no destination": {Environment: "staging", SampleRate: 1},
	}

	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer

			previous := log.Logger
			log.Logger = zerolog.New(&logs)

			t.Cleanup(func() { log.Logger = previous })

			require.NoError(t, InitReporter(cfg, "signer"))
			// BindClient(nil) leaves the hub's disabled client: no destination.
			require.Empty(t, sentry.CurrentHub().Client().Options().Dsn)
			require.JSONEq(
				t,
				`{"level":"warn","environment":"staging","message":"error reporting disabled: no destination configured"}`,
				logs.String(),
			)
		})
	}
}
