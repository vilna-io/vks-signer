package api_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/report"
)

// A handler panic unwinds through the generated server's span. The SDK's default
// is to record the panic's value on that span as an exception event; the process
// builds its provider without that, so the value reaches no span. The provider here
// is the production one, with a recorder attached.
//
//nolint:paralleltest // ConfigureTracing installs the process-wide tracer provider.
func TestAPanicValueReachesNoSpan(t *testing.T) {
	provider, err := bootstrap.ConfigureTracing(t.Context(), config.TracingConfig{}, "api")
	require.NoError(t, err)

	t.Cleanup(func() { bootstrap.ShutdownTracing(context.WithoutCancel(t.Context()), provider) })

	recorder := tracetest.NewSpanRecorder()
	provider.RegisterSpanProcessor(recorder)

	const sentinel = "PANIC_VALUE_SENTINEL_password-hunter2"

	server := newTestServer(t, &deps{identity: stubIdentity{panicWith: sentinel}, tracer: provider})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusInternalServerError, got.status)

	ended := recorder.Ended()
	require.NotEmpty(t, ended)

	for _, span := range ended {
		require.NotContains(t, span.Status().Description, sentinel)

		for _, event := range span.Events() {
			for _, attribute := range event.Attributes {
				require.NotContains(t, attribute.Value.String(), sentinel, event.Name)
			}
		}
	}
}

// Trace context is the outermost middleware: the access line of a request that
// arrives with a traceparent carries that trace's id, and a request without one
// carries none.
//
//nolint:paralleltest // swaps the global zerolog writer.
func TestTheAccessLineCarriesTheCallersTrace(t *testing.T) {
	var out bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(&out).Hook(report.TraceContext{})

	t.Cleanup(func() { log.Logger = previous })

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/status", nil)
	require.NoError(t, err)

	request.Header.Set("Traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")

	response, err := server.Client().Do(request)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	do(t, server, http.MethodGet, "/v1/status", "", "")

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 2)
	require.Contains(t, lines[0], `"trace_id":"0af7651916cd43dd8448eb211c80319c"`)
	require.NotContains(t, lines[1], "trace_id")
}
