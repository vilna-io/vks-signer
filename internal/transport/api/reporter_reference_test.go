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
	"github.com/gokern/secret"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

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
		config.ReporterConfig{
			DSN:         secret.Value(sink.URL[:7] + "fixture@" + sink.URL[7:] + "/1"),
			Environment: "development",
		},
		"api",
	))
	client := sentry.CurrentHub().Client()
	t.Cleanup(func() {
		client.Close()
		sentry.CurrentHub().BindClient(nil)
		sink.Close()
	})
	cases := []struct{ method, reported, path string }{
		{"GET", "GET", "/first_PATH_SECRET"},
		{"POST", "POST", "/second_PATH_SECRET"},
		{"METHOD_SECRET", "_OTHER", "/third_PATH_SECRET"},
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
		responses[i] = httptest.NewRecorder()
		joined.Go(func() {
			barrier, barrierErr := middleware.Recovery()
			if barrierErr != nil {
				responses[i].WriteHeader(http.StatusTeapot)

				return
			}
			barrier(http.HandlerFunc(reporterPanicOrigin)).ServeHTTP(responses[i], request)
		})
	}
	joined.Wait()
	require.NotContains(t, logs.String(), "QUERY_SECRET")
	require.NotContains(t, logs.String(), "PATH_SECRET", "a panic report never names the path")
	require.NotContains(t, logs.String(), "METHOD_SECRET", "a panic report names only a standard method")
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
	require.Len(t, deliveries, len(cases), "each recovered request must reach the real sink exactly once")
	events := make(map[string]map[string]any)
	for range cases {
		body := <-deliveries
		require.NotContains(t, string(body), "QUERY_SECRET")
		require.NotContains(t, string(body), "PATH_SECRET")
		require.NotContains(t, string(body), "METHOD_SECRET")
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
		method, ok := custom["method"].(string)
		require.True(t, ok)
		events[method] = custom
	}
	for _, test := range cases {
		require.Contains(t, events, test.reported)
		require.Len(t, events[test.reported], 1, "only the sanitized method is attached: no path, no tracer")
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
	barrier, err := middleware.Recovery()
	require.NoError(t, err)

	handler := barrier(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }),
	)
	require.PanicsWithValue(t, http.ErrAbortHandler, func() {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), "GET", "/abort", nil))
	})
}
