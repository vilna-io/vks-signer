package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The internal contract surface describes unprefixed routes and the signer mux
// mounts them at /v1. Both halves are asserted:
// the prefixed path answers, and the unprefixed one does not, so a server that
// simply forgot the prefix cannot pass.
func TestServerMountsGeneratedRoutesUnderV1(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	mounted := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusOK, mounted.status)
	require.Contains(t, mounted.header.Get("Content-Type"), "application/json")

	unprefixed := do(t, server, http.MethodGet, "/status", "", "")
	require.Equal(t, http.StatusNotFound, unprefixed.status,
		"the unprefixed contract path must not be served: /v1 is the public mount")
}

// No operation of this contract answers 501 any more: every one of the
// twenty-two is implemented in this package.
//
// The compiler already refuses a Handler that misses one — the assertion in
// handler.go is what enforces that — so what this test adds is the other
// direction: a route that IS declared but was never reachable through the
// mounted router would still answer 404 or 501 here.
func TestNoOperationOfThisContractAnswersNotImplemented(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	const pid = "01993c3c-0000-7000-8000-000000000301"

	type contractRoute struct {
		method string
		path   string
		body   string
		// action marks the routes that reach a handler whatever the stubs
		// hold. A read whose stub is empty legitimately answers 404 — an
		// unknown resource id or a settings row never written — which is
		// indistinguishable from an unrouted path by status alone; an action
		// is not, so those carry the stronger assertion.
		action bool
	}

	routes := []contractRoute{
		{http.MethodGet, "/v1/status", "", false},
		{http.MethodGet, "/v1/hub-pairing", "", false},
		{http.MethodPost, "/v1/hub-pairing/actions/begin", `{"enrollment_token":"vksenroll:v1:x"}`, true},
		{http.MethodPost, "/v1/hub-pairing/actions/confirm", "", true},
		{http.MethodPost, "/v1/hub-pairing/actions/cancel", "", true},
		{http.MethodGet, "/v1/settings", "", false},
		{http.MethodPut, "/v1/settings", `{"name":"signer-01"}`, true},
		{http.MethodGet, "/v1/invitations", "", false},
		{http.MethodGet, "/v1/invitations/" + pid, "", false},
		{http.MethodPost, "/v1/invitations/" + pid + "/actions/accept", "", true},
		{http.MethodPost, "/v1/invitations/" + pid + "/actions/reject", "", true},
		{http.MethodPost, "/v1/invitations/" + pid + "/actions/revoke", `{"participants_checked":true}`, true},
		{http.MethodGet, "/v1/vaults", "", false},
		{http.MethodGet, "/v1/vaults/" + pid, "", false},
		{
			http.MethodPost, "/v1/vaults/" + pid + "/actions/confirm-removal",
			`{"vault_hash":"sha256:` + strings.Repeat("a", 64) + `"}`, true,
		},
		{http.MethodGet, "/v1/accounts", "", false},
		{http.MethodGet, "/v1/accounts/" + pid, "", false},
		{http.MethodGet, "/v1/transactions", "", false},
		{http.MethodGet, "/v1/transactions/" + pid, "", false},
		{http.MethodPost, "/v1/transactions/" + pid + "/actions/approve", "", true},
		{http.MethodPost, "/v1/transactions/" + pid + "/actions/reject", "", true},
		{http.MethodGet, "/v1/audit-events", "", false},
	}

	require.Len(t, routes, 22, "the contract declares twenty-two of these operations")

	for _, declared := range routes {
		contentType := ""
		if declared.body != "" {
			contentType = "application/json"
		}

		got := do(t, server, declared.method, declared.path, contentType, declared.body)

		require.NotEqual(t, http.StatusNotImplemented, got.status, declared.path)
		require.NotEqual(t, http.StatusMethodNotAllowed, got.status, declared.path)

		if declared.action {
			require.NotEqual(t, http.StatusNotFound, got.status, declared.path)
		}
	}
}

// Every read that answers with a collection rather than a resource is served
// 200 even when empty — the page stubs the suite defaults to carry a resolved
// pager, which is what a real service returns for an empty collection. The
// two settings reads cannot join them: an unwritten settings row is the
// contract's own 404, so nothing about them can be asserted by status alone.
func TestServerServesEveryReadThisProcessOwns(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	for _, path := range []string{
		"/v1/status", "/v1/hub-pairing",
		"/v1/invitations", "/v1/vaults", "/v1/accounts",
		"/v1/transactions", "/v1/audit-events",
	} {
		got := do(t, server, http.MethodGet, path, "", "")

		require.Equal(t, http.StatusOK, got.status, path)
	}
}
