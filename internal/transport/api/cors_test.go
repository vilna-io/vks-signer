package api_test

import (
	"maps"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// Signer-app and signer API are separate processes and may have different
// origins, so a preflight is answered with exactly the browser compatibility
// that client needs and nothing more.
func TestPreflightIsAnsweredWithoutCredentials(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	got := do(t, server, http.MethodOptions, "/v1/status", "", "")

	require.Equal(t, http.StatusNoContent, got.status)
	require.Empty(t, got.body, "a preflight answer carries no body")
	require.Equal(t, "https://signer.example", got.header.Get("Access-Control-Allow-Origin"))
	require.Equal(t, "GET, POST, PUT, DELETE, OPTIONS", got.header.Get("Access-Control-Allow-Methods"))
	require.Equal(t, "Authorization, Content-Type, X-Signer-Activity", got.header.Get("Access-Control-Allow-Headers"))
}

// A browser sends a preflight for PUT /v1/settings before renaming the node,
// and the answer must name PUT, or the SPA's only write is refused while every
// server-side client keeps succeeding -- the manual pass of the node-names
// plan found exactly that.
func TestPreflightForTheSettingsWriteNamesPut(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	got := do(t, server, http.MethodOptions, "/v1/settings", "", "")

	require.Equal(t, http.StatusNoContent, got.status)
	require.Contains(t, got.header.Get("Access-Control-Allow-Methods"), "PUT")
}

// The absence is the requirement, not an omission: credentialed CORS and
// cookies are forbidden for this API, and a wildcard origin combined with
// credentials is exactly the combination browsers reject and reviewers miss.
func TestNoResponseIsCredentialed(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	for _, got := range []response{
		do(t, server, http.MethodOptions, "/v1/status", "", ""),
		do(t, server, http.MethodGet, "/v1/status", "", ""),
	} {
		require.Empty(t, got.header.Values("Access-Control-Allow-Credentials"))
		require.Empty(t, got.header.Values("Set-Cookie"))
	}
}

// A preflight is not the only response a browser reads: the actual request
// carries the same permission, or the answer is discarded after the fact.
func TestOrdinaryResponsesCarryTheSameCORSPermission(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")

	require.Equal(t, http.StatusOK, got.status)
	require.Equal(t, "https://signer.example", got.header.Get("Access-Control-Allow-Origin"))
	require.Equal(t, "GET, POST, PUT, DELETE, OPTIONS", got.header.Get("Access-Control-Allow-Methods"))
	require.Equal(t, "Authorization, Content-Type, X-Signer-Activity", got.header.Get("Access-Control-Allow-Headers"))
}

// An untrusted or absent Origin receives no browser CORS permission. A valid
// bearer can still authorize an HTTP client; forwarded hosts and cookies do not
// grant browser access.
func TestUntrustedOriginsAndCookiesDoNotGrantCORSPermission(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	cases := []struct {
		name   string
		header http.Header
	}{
		{name: "an unknown origin", header: http.Header{
			"Origin": []string{"https://an-origin-this-signer-never-heard-of.example"},
		}},
		{name: "a forged host", header: http.Header{
			"X-Forwarded-Host": []string{"signer.attacker.example"},
		}},
		{name: "an invented cookie jar", header: http.Header{
			"Cookie": []string{"session=forged; ory_kratos_session=forged"},
		}},
		{name: "all three at once", header: http.Header{
			"Origin":           []string{"null"},
			"X-Forwarded-Host": []string{"signer.attacker.example"},
			"Cookie":           []string{"session=forged"},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/status", nil)
			require.NoError(t, err)

			maps.Copy(request.Header, tc.header)

			// Host is a field rather than a header on an outbound request,
			// so a forged authority has to be set here to be sent at all.
			request.Host = "signer.attacker.example"

			request.Header.Set("Authorization", "Bearer boundary-fixture")
			result, err := server.Client().Do(request)
			require.NoError(t, err)

			defer func() { require.NoError(t, result.Body.Close()) }()

			require.Equal(t, http.StatusOK, result.StatusCode)
			require.Empty(t, result.Header.Get("Access-Control-Allow-Origin"))
			require.Empty(t, result.Header.Values("Access-Control-Allow-Credentials"))
			require.Empty(t, result.Header.Values("Set-Cookie"))
		})
	}
}
