package problem

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
)

// unavailableFromContext is exercised directly, rather than only
// through the HTTP chain, because the Canceled half cannot be observed from
// a live client the way the request budget can (chain_bounds_test.go's
// TestARequestPastItsBudgetIsCancelled) — a client that cancels its own
// request has already given up on the response its own cancellation caused
// the server to compute, so there is nothing to read the code back from.
//
// The two codes are asserted distinct because that is the entire point of
// splitting them: an operator reading a 503 spike
// needs "we stopped you" and "you left" to be different lines.
func TestUnavailableFromContextClassifiesDeadlineAndCancelDistinctly(t *testing.T) {
	t.Parallel()

	deadline := unavailableFromContext(werr.Wrapf(context.DeadlineExceeded, "reading signer identity"))
	require.NotNil(t, deadline)
	require.Equal(t, http.StatusServiceUnavailable, deadline.StatusCode)
	require.Equal(t, codeRequestTimeout, deadline.Response.Code)

	canceled := unavailableFromContext(werr.Wrapf(context.Canceled, "reading signer identity"))
	require.NotNil(t, canceled)
	require.Equal(t, http.StatusServiceUnavailable, canceled.StatusCode)
	require.Equal(t, codeRequestCanceled, canceled.Response.Code)

	require.NotEqual(t, deadline.Response.Code, canceled.Response.Code)

	require.Nil(t, unavailableFromContext(errors.New("an ordinary use-case failure")),
		"anything that is not a context error must fall through to errorz instead")
}
