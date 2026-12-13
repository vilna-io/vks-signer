package problem_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/report"
	"github.com/vilna-io/vks-signer/internal/transport/api/middleware"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

func captureTexts(t *testing.T) func() []string {
	t.Helper()

	var (
		mu    sync.Mutex
		texts []string
	)

	report.Register(func(_ context.Context, _ error, msg string) {
		mu.Lock()
		defer mu.Unlock()

		texts = append(texts, msg)
	})
	t.Cleanup(func() { report.Register(nil) })

	return func() []string {
		mu.Lock()
		defer mu.Unlock()

		return append([]string(nil), texts...)
	}
}

// Every 5xx the service answers is reported once: the expired budget, the
// refusal at the in-flight limit and a sentinel answered 503. A caller that left
// is not reported.
//
//nolint:paralleltest // the reporter is process-wide
func TestEveryServerStatusIsReportedOnce(t *testing.T) {
	texts := captureTexts(t)

	_ = problem.ResolveDefault(t.Context(), werr.Wrap(context.DeadlineExceeded))
	require.Equal(t, []string{"request exceeded its budget"}, texts())

	_ = problem.ResolveDefault(t.Context(), werr.Wrap(context.Canceled))
	require.Len(t, texts(), 1, "a departed caller is not reported")

	_ = problem.ResolveDefault(t.Context(), errorz.BackendFailure)
	require.Equal(t, "public server error answered", texts()[1])

	rec := httptest.NewRecorder()
	middleware.Overloaded().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "request shed at the in-flight limit", texts()[2])
	require.Len(t, texts(), 3)
}
