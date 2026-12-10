package api_test

import (
	"bytes"
	"encoding/json"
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

	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/report"
)

// A recovered panic's value is whatever the panicking code passed, which can be a
// request body or a credential. The log line and the captured event name the
// panic's type and its frames, never the value; the frame of the panic site is
// kept so the report still groups by where it was raised.
//
//nolint:paralleltest // swaps the global logger and the global reporter.
func TestAPanicValueReachesNeitherTheLogLineNorTheReport(t *testing.T) {
	var out bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(&out).Hook(report.ContextFields{})

	t.Cleanup(func() { log.Logger = previous })

	deliveries := make(chan []byte, 2)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			deliveries <- body
		}

		w.WriteHeader(http.StatusOK)
	}))

	require.NoError(t, bootstrap.InitReporter(
		config.ReporterConfig{
			DSN:         secret.Value(sink.URL[:7] + "fixture@" + sink.URL[7:] + "/1"),
			Environment: "development",
			SampleRate:  1,
		},
		"api",
	))

	client := sentry.CurrentHub().Client()

	t.Cleanup(func() {
		client.Close()
		sentry.CurrentHub().BindClient(nil)
		sink.Close()
	})

	const sentinel = "PANIC_VALUE_SENTINEL_password-hunter2"

	server := newTestServer(t, &deps{identity: stubIdentity{panicWith: sentinel}})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusInternalServerError, got.status)
	require.True(t, client.Flush(5*time.Second))

	require.Contains(t, out.String(), `"message":"HTTP handler panicked"`)
	require.Contains(t, out.String(), `"error":"panic: string"`)
	require.NotContains(t, out.String(), sentinel, "the log line carries the panic's type, never its value")

	require.Len(t, deliveries, 1)

	body := <-deliveries
	require.NotContains(t, string(body), sentinel, "the report carries the panic's type, never its value")

	var event sentryEvent

	require.NoError(t, json.Unmarshal(bytes.Split(body, []byte("\n"))[2], &event))
	require.NotEmpty(t, event.Exception)

	last := event.Exception[len(event.Exception)-1]
	require.Equal(t, "panic: string", last.Value)
	require.NotEmpty(t, last.Stacktrace.Frames)
	require.Contains(t, last.Stacktrace.Frames[len(last.Stacktrace.Frames)-1].Function, "stubIdentity.Metadata",
		"the innermost frame is the panic site, not the barrier")
}

// sentryEvent is the part of a delivered event this test reads.
type sentryEvent struct {
	Exception []sentryException `json:"exception"`
}

type sentryException struct {
	Type       string           `json:"type"`
	Value      string           `json:"value"`
	Stacktrace sentryStacktrace `json:"stacktrace"`
}

type sentryStacktrace struct {
	Frames []sentryFrame `json:"frames"`
}

type sentryFrame struct {
	Function string `json:"function"`
}
