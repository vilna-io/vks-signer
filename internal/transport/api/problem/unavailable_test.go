package problem_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// A request the boundary itself stopped is classified by ResolveDefault before
// errorz is consulted, and it is checked here through that entry point because
// the Canceled half cannot be observed from a live client the way the request
// budget can (chain_bounds_test.go's TestARequestPastItsBudgetIsCancelled) — a
// client that cancels its own request has already given up on the response its
// own cancellation caused the server to compute, so there is nothing to read
// the code back from.
//
// The two codes are asserted distinct because that is the entire point of
// splitting them: an operator reading a 503 spike
// needs "we stopped you" and "you left" to be different lines.
func TestResolveDefaultClassifiesDeadlineAndCancelDistinctly(t *testing.T) {
	t.Parallel()

	deadline := problem.ResolveDefault(t.Context(), werr.Wrapf(context.DeadlineExceeded, "reading signer identity"))
	require.NotNil(t, deadline)
	require.Equal(t, http.StatusServiceUnavailable, deadline.StatusCode)
	require.Equal(t, "request.timeout", deadline.Response.Code)

	canceled := problem.ResolveDefault(t.Context(), werr.Wrapf(context.Canceled, "reading signer identity"))
	require.NotNil(t, canceled)
	require.Equal(t, 499, canceled.StatusCode)
	require.Equal(t, "Client Closed Request", canceled.Response.Title)
	require.Equal(t, "request.canceled", canceled.Response.Code)

	require.NotEqual(t, deadline.Response.Code, canceled.Response.Code)

	resolved := errorz.Resolve(errorz.SignerNameRequired)
	require.NotNil(t, resolved)

	ordinary := problem.ResolveDefault(t.Context(), errorz.SignerNameRequired)
	require.NotNil(t, ordinary)
	require.Equal(t, resolved.Code, ordinary.Response.Code,
		"anything that is not a context error must fall through to errorz instead")
}
