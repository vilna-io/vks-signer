package api_test

import (
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Deadline expiry must cancel the handler's context and return Unavailable,
// rather than merely severing the socket or reporting an internal failure.
func TestARequestPastItsBudgetIsCancelled(t *testing.T) {
	t.Parallel()

	const testBudget = 50 * time.Millisecond

	server := newTestServer(t, &deps{
		identity:       stubIdentity{blockOnContext: true},
		requestTimeout: testBudget,
	})

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/status", nil)
	require.NoError(t, err)

	req.Header.Set("Authorization", "Bearer boundary-fixture")
	result, err := server.Client().Do(req)
	require.NoError(t, err, "the request budget must answer the client, not merely stop the handler")

	defer func() { require.NoError(t, result.Body.Close()) }()

	body, err := io.ReadAll(result.Body)
	require.NoError(t, err)

	require.Equal(t, http.StatusServiceUnavailable, result.StatusCode,
		"an expired request budget must return Unavailable, not an internal failure")
	require.Contains(
		t,
		string(body),
		"\"code\":\"request.timeout\"",
		"distinct from a caller disconnect and from admission's own request.overloaded, so an operator can tell them apart",
	)
}

// with the admission cap at one and one request already in flight, a
// second, concurrent request is refused immediately with 503 — before it
// ever reaches a handler — rather than queued behind the first.
func TestASecondRequestPastTheInFlightCapIsRefused(t *testing.T) {
	t.Parallel()

	hold := make(chan struct{})
	entered := make(chan struct{})

	// release is idempotent and deferred immediately, before any assertion
	// below can fail: without it, a failed require between here and the
	// explicit release() call would runtime.Goexit out of this test with the
	// background goroutine still parked on <-hold, and the httptest server's
	// own Close (registered by newTestServer) would then block the whole
	// package forever waiting for that one request to finish.
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(hold) }) }

	defer release()

	server := newTestServer(t, &deps{
		identity:    stubIdentity{metadata: testIdentity(t), hold: hold, entered: entered},
		maxInFlight: 1,
	})

	type outcome struct {
		status int
		err    error
	}

	firstDone := make(chan outcome, 1)

	go func() {
		//nolint:noctx // a bare client call is fine for a background test helper
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/status", nil)
		request.Header.Set("Authorization", "Bearer boundary-fixture")
		resp, doErr := server.Client().Do(request)
		if doErr != nil {
			firstDone <- outcome{err: doErr}

			return
		}

		defer func() { _ = resp.Body.Close() }()

		firstDone <- outcome{status: resp.StatusCode}
	}()

	<-entered // the first request now holds the API's one admitted slot

	second := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusServiceUnavailable, second.status)
	require.Equal(t, "no-store", second.header.Get("Cache-Control"))
	require.Equal(t, "1", second.header.Get("Retry-After"))
	require.Contains(t, second.body, "\"code\":\"request.overloaded\"")

	release()

	first := <-firstDone
	require.NoError(t, first.err)
	require.Equal(t, http.StatusOK, first.status, "the request holding the one slot must still succeed")
}
