//nolint:testpackage // verifies the private transport activity parser.
package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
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
		active, err := parseActivity(request.Header)
		require.Equal(t, testCase.invalid, err != nil)
		require.Equal(t, testCase.active, active)
	}
}
