package api_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/report"
)

// a handler panic behind the real chain must not reach net/http's own
// recovery. It must come back as this API's generic Problem+JSON 500, log
// one structured error line carrying the panic and its stack, and leave the
// server able to answer the next request — proving the barrier converts
// rather than merely logs.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestAPanickingHandlerIsRecoveredAsAProblem(t *testing.T) {
	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out).Hook(report.ContextFields{})
	t.Cleanup(func() { log.Logger = previous })

	panicValue := "deliberate panic for TestAPanickingHandlerIsRecoveredAsAProblem"
	server := newTestServer(t, &deps{identity: stubIdentity{panicWith: panicValue}})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")

	require.Equal(t, http.StatusInternalServerError, got.status)
	require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
	require.Contains(t, got.body, "\"status\":500")
	require.NotContains(t, got.body, "deliberate panic",
		"the raw panic value must not reach the response body")

	logged := out.String()
	require.Contains(t, logged, "\"level\":\"error\"")
	require.Contains(t, logged, "\"message\":\"HTTP handler panicked\"")
	require.Contains(t, logged, "\"error\":\"panic: string\"")
	require.NotContains(t, logged, panicValue, "the line names the panic's type, never its value")
	require.Contains(t, logged, "\"stack\"", "the frames stay on the line for an operator with no reporter")

	// The server itself is still serving: a second, unrelated request behind
	// the same chain succeeds.
	still := do(t, server, http.MethodGet, "/v1/hub-pairing", "", "")
	require.NotEqual(t, http.StatusInternalServerError, still.status)
}

// The recovery barrier must return a generic Problem+JSON 500 even when no
// error reporter is configured.
func TestAPanickingHandlerAnswersEvenWithNoReporterBound(t *testing.T) {
	t.Parallel()

	panicValue := "deliberate panic for TestAPanickingHandlerAnswersEvenWithNoReporterBound"
	server := newTestServer(t, &deps{identity: stubIdentity{panicWith: panicValue}})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusInternalServerError, got.status)
}
