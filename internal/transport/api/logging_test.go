package api_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

// every request this API answers gets one log line naming its method,
// path, status and duration.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestEveryRequestIsLogged(t *testing.T) {
	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusOK, got.status)

	line := out.String()
	require.Contains(t, line, "\"method\":\"GET\"")
	require.Contains(t, line, "\"path\":\"/v1/status\"")
	require.Contains(t, line, "\"status\":200")
	require.Contains(t, line, "\"duration_ms\"")
	require.Contains(t, line, "\"response_bytes\"")
}

// A request body must never reach a log line: the one route that decodes one
// decodes an enrollment token, and this is the seam a leak would use.
//
//nolint:paralleltest // swaps the global zerolog writer; see the restore below.
func TestARequestBodyNeverReachesTheLogLine(t *testing.T) {
	previous := log.Logger

	var out bytes.Buffer

	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = previous })

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	const secretToken = "vksenroll:v1:MUST-NOT-REACH-THE-LOG-STREAM"

	do(t, server, http.MethodPost, "/v1/hub-pairing/actions/begin", "application/json",
		`{"enrollment_token":"`+secretToken+`"}`)

	require.NotContains(t, out.String(), secretToken)
	require.NotContains(t, out.String(), "enrollment_token")
}
