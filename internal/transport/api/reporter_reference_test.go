package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"

	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

//nolint:paralleltest // configures the reporter once, then concurrently exercises request-local capture.
func TestRecoveryReportsConcurrentOriginAndPrivateMetadata(t *testing.T) {
	var logs reporterLogBuffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = previous })
	deliveries := make(chan []byte, 4)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			deliveries <- body
		}
		w.WriteHeader(http.StatusOK)
	}))
	require.NoError(t, bootstrap.InitReporter(
		config.ReporterConfig{DSN: sink.URL[:7] + "fixture@" + sink.URL[7:] + "/1", Environment: "development"},
		"api",
	))
	client := sentry.CurrentHub().Client()
	t.Cleanup(func() {
		client.Close()
		sentry.CurrentHub().BindClient(nil)
		sink.Close()
	})
	cases := []struct{ method, path, traceID, spanID string }{
		{"GET", "/first", "11111111111111111111111111111111", "1111111111111111"},
		{"POST", "/second", "22222222222222222222222222222222", "2222222222222222"},
	}
	responses := make([]*httptest.ResponseRecorder, len(cases))
	var joined sync.WaitGroup
	for i, test := range cases {
		request := httptest.NewRequestWithContext(
			t.Context(),
			test.method,
			test.path+"?secret=QUERY_SECRET",
			strings.NewReader(
				`{
"password":"BODY_SECRET",
"temporary_password":"TEMPORARY_SECRET",
"token":"TOKEN_SECRET",
"code":"CODE_SECRET",
"otpauth_uri":"otpauth://totp/URI_SECRET"
}`,
			),
		)
		request.Header.Set("Authorization", "Bearer HEADER_SECRET")
		tid, err := trace.TraceIDFromHex(test.traceID)
		require.NoError(t, err)
		sid, err := trace.SpanIDFromHex(test.spanID)
		require.NoError(t, err)
		request = request.WithContext(
			trace.ContextWithSpanContext(
				request.Context(),
				trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid}),
			),
		)
		responses[i] = httptest.NewRecorder()
		joined.Go(func() {
			middleware.Recovery(http.HandlerFunc(reporterPanicOrigin)).ServeHTTP(responses[i], request)
		})
	}
	joined.Wait()
	require.NotContains(t, logs.String(), "QUERY_SECRET")
	require.NotContains(t, logs.String(), "HEADER_SECRET")
	require.NotContains(t, logs.String(), "BODY_SECRET")
	for _, credential := range []string{"TEMPORARY_SECRET", "TOKEN_SECRET", "CODE_SECRET", "URI_SECRET"} {
		require.NotContains(t, logs.String(), credential)
	}
	require.True(t, client.Flush(5*time.Second))
	for _, response := range responses {
		require.Equal(t, 500, response.Code)
		require.NotContains(t, response.Body.String(), "origin panic")
	}
	require.Len(t, deliveries, 2, "each recovered request must reach the real sink exactly once")
	events := make(map[string]map[string]any)
	for range 2 {
		body := <-deliveries
		require.NotContains(t, string(body), "QUERY_SECRET")
		require.NotContains(t, string(body), "HEADER_SECRET")
		require.NotContains(t, string(body), "BODY_SECRET")
		for _, credential := range []string{"TEMPORARY_SECRET", "TOKEN_SECRET", "CODE_SECRET", "URI_SECRET"} {
			require.NotContains(t, string(body), credential)
		}
		require.Contains(
			t,
			string(body),
			"reporterPanicOrigin",
			"original panic function must survive SDK stack extraction",
		)
		var event map[string]any
		require.NoError(t, json.Unmarshal(bytes.Split(body, []byte("\n"))[2], &event))
		contexts, ok := event["contexts"].(map[string]any)
		require.True(t, ok)
		custom, ok := contexts["report"].(map[string]any)
		require.True(t, ok)
		path, ok := custom["path"].(string)
		require.True(t, ok)
		events[path] = custom
	}
	for _, test := range cases {
		require.Equal(t, test.method, events[test.path]["method"])
		require.Equal(t, test.traceID, events[test.path]["trace_id"])
		require.Equal(t, test.spanID, events[test.path]["span_id"])
	}
}

func reporterPanicOrigin(http.ResponseWriter, *http.Request) { panic("origin panic") }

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

func TestRecoveryPassesErrAbortHandlerThrough(t *testing.T) {
	t.Parallel()
	handler := middleware.Recovery(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }),
	)
	require.PanicsWithValue(t, http.ErrAbortHandler, func() {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), "GET", "/abort", nil))
	})
}
