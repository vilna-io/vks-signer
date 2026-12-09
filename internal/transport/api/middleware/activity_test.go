package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

func TestActivityHeaderStrict(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		values          []string
		active, invalid bool
	}{
		{nil, false, false}, {[]string{"active"}, true, false}, {[]string{""}, false, true},
		{[]string{"Active"}, false, true}, {[]string{"active, active"}, false, true},
		{[]string{"active", "active"}, false, true},
	} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/status", nil)
		for _, value := range testCase.values {
			request.Header.Add("X-Signer-Activity", value)
		}

		var (
			reached bool
			active  = decode.Activity(request.Context())
		)

		recorder := httptest.NewRecorder()
		middleware.CaptureActivity(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			reached = true
			active = decode.Activity(r.Context())
		})).ServeHTTP(recorder, request)

		require.Equal(t, testCase.invalid, !reached, testCase.values)
		require.Equal(t, testCase.invalid, recorder.Code == http.StatusBadRequest, testCase.values)

		if !testCase.invalid {
			require.True(t, active.Valid)
			require.Equal(t, testCase.active, active.Val, testCase.values)
		}
	}
}

// TestCaptureActivityChallengesAnUnauthorizedAnswer pins the bearer challenge
// the wrapped writer adds to a 401 and only to a 401.
func TestCaptureActivityChallengesAnUnauthorizedAnswer(t *testing.T) {
	t.Parallel()

	for status, want := range map[int]string{http.StatusUnauthorized: "Bearer", http.StatusOK: ""} {
		recorder := httptest.NewRecorder()
		middleware.CaptureActivity(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		})).ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

		require.Equal(t, want, recorder.Header().Get("WWW-Authenticate"), status)
	}
}
