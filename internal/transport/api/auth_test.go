package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	entryapi "github.com/vilna-io/vks-signer/internal/entrypoints/api"
	"github.com/vilna-io/vks-signer/internal/infrastructure/authcrypto"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

type authHTTPFixture struct {
	server    *httptest.Server
	service   *authservice.Service
	repo      *postgres.AuthRepo
	now       atomic.Int64
	temporary string
}
type authHTTPReply struct {
	status int
	header http.Header
	body   map[string]any
}

func newAuthHTTPFixture(t *testing.T) *authHTTPFixture {
	t.Helper()
	db := pgtest.New(t, "../../../database/postgres/migrations")
	pool := db.Pool(t)
	database := postgres.NewHandle(pool)
	repo := postgres.NewIdentityRepo(database)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	worker, err := keyprotector.OpenSigner(t.Context(), dir, repo)
	require.NoError(t, err)
	require.NoError(t, worker.Close(t.Context()))
	custody, err := keyprotector.OpenAPI(t.Context(), dir, repo)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custody.Close(context.WithoutCancel(t.Context()))) })
	metadata, err := custody.Metadata(t.Context())
	require.NoError(t, err)
	fixture := &authHTTPFixture{repo: postgres.NewAuthRepo(database)}
	fixture.now.Store(time.Now().UTC().Truncate(30 * time.Second).Add(time.Second).Unix())
	fixture.service = authservice.New(authservice.Params{
		Settings:  fixture.repo,
		Users:     fixture.repo,
		Sessions:  fixture.repo,
		TOTP:      fixture.repo,
		Manager:   postgres.NewManager(database),
		Hasher:    authtest.CheapHasher{},
		Codes:     authcrypto.NewTOTPCodes(),
		Protector: custody.TOTPProtector(),
		SignerID:  metadata.SignerID,
		Now:       func() time.Time { return time.Unix(fixture.now.Load(), 0) },
		Config: authservice.Config{
			TempPasswordTTL:   24 * time.Hour,
			SessionTTL:        12 * time.Hour,
			SessionIdleTTL:    30 * time.Minute,
			LimitedSessionTTL: 10 * time.Minute,
			TOTPDraftTTL:      5 * time.Minute,
		},
		OwnerActivated: func(id auth.UserID, version int64) {
			_ = bootstrap.RemoveInitialOwnerCredentials(dir, id, version)
		},
	})
	require.NoError(t, bootstrap.EnsureInitialOwner(t.Context(), fixture.service, dir))
	content, err := os.ReadFile(filepath.Join(dir, "owner-credentials.txt"))
	require.NoError(t, err)
	for line := range strings.SplitSeq(string(content), "\n") {
		if after, ok := strings.CutPrefix(line, "password: "); ok {
			fixture.temporary = after
		}
	}
	attempt := pairingservice.NewAttempt()
	t.Cleanup(func() { require.NoError(t, attempt.Close()) })
	handler, err := entryapi.Wire(
		pool,
		custody,
		statusservice.NewProcess(),
		attempt,
		config.PairingConfig{AttemptTTL: time.Minute},
		config.APIHTTPConfig{RequestTimeout: 5 * time.Second, MaxInFlight: 32},
		tracenoop.NewTracerProvider(),
		metricnoop.NewMeterProvider(),
		insecure.NewCredentials(),
		fixture.service,
		apimiddleware.AllowedOrigins{"https://signer.example"},
	)
	require.NoError(t, err)
	fixture.server = httptest.NewServer(handler)
	t.Cleanup(fixture.server.Close)

	return fixture
}

func (a *authHTTPFixture) call(
	t *testing.T,
	method, path, token string,
	input any,
	activity ...string,
) authHTTPReply {
	t.Helper()
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		require.NoError(t, err)
		body = bytes.NewReader(encoded)
	}

	return a.raw(t, method, path, token, body, activity...)
}

func (a *authHTTPFixture) raw(
	t *testing.T,
	method, path, token string,
	body io.Reader,
	activity ...string,
) authHTTPReply {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, a.server.URL+"/v1"+path, body)
	require.NoError(t, err)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	for _, value := range activity {
		request.Header.Add("X-Signer-Activity", value)
	}
	response, err := a.server.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	result := authHTTPReply{status: response.StatusCode, header: response.Header}
	if response.StatusCode != http.StatusNoContent {
		require.NoError(t, json.NewDecoder(response.Body).Decode(&result.body))
	}
	if response.StatusCode == http.StatusUnauthorized {
		require.Equal(t, []string{"Bearer"}, response.Header.Values("WWW-Authenticate"))
	}
	require.Equal(t, "no-store", response.Header.Get("Cache-Control"))

	return result
}
func (r authHTTPReply) item(t *testing.T) map[string]any {
	t.Helper()

	return authObject(t, r.body, "item")
}

func (r authHTTPReply) token(t *testing.T) string {
	t.Helper()
	value := authString(t, r.item(t), "token")
	require.NotEmpty(t, value)

	return value
}
func (r authHTTPReply) flow(t *testing.T) string {
	t.Helper()
	item := r.item(t)
	if session, ok := item["session"].(map[string]any); ok {
		item = session
	}
	flow, ok := item["flow"].(map[string]any)
	require.True(t, ok)
	state := authString(t, flow, "state")

	return state
}

const ownerPassword = "permanent-owner-password"

func (a *authHTTPFixture) owner(t *testing.T) string {
	t.Helper()
	login := a.call(t, "POST", "/sessions", "", map[string]any{"login": "owner", "password": a.temporary})
	require.Equal(t, 201, login.status)
	require.Equal(t, "activation_required", login.flow(t))
	old := login.token(t)
	activated := a.call(
		t,
		"POST",
		"/sessions/current/actions/activate",
		old,
		map[string]any{"password": ownerPassword},
	)
	require.Equal(t, 200, activated.status)
	require.Equal(t, "authenticated", activated.flow(t))
	require.Equal(t, 401, a.call(t, "GET", "/sessions/current", old, nil).status)

	return activated.token(t)
}
func passwordConfirmation(password string) map[string]any {
	return map[string]any{"kind": "password", "password": password}
}
func (a *authHTTPFixture) code(t *testing.T, uri string) string {
	t.Helper()
	parsed, err := url.Parse(uri)
	require.NoError(t, err)
	code, err := totp.GenerateCode(parsed.Query().Get("secret"), time.Unix(a.now.Load(), 0))
	require.NoError(t, err)

	return code
}

func managementOperations() []struct{ method, path string } {
	return []struct{ method, path string }{
		{
			"GET",
			"/status",
		},
		{"GET", "/settings"},
		{"PUT", "/settings"},
		{"GET", "/hub-pairing"},
		{"GET", "/hub-support"},
		{"POST", "/hub-pairing/actions/begin"},
		{"POST", "/hub-pairing/actions/confirm"},
		{"POST", "/hub-pairing/actions/cancel"},
		{
			"GET",
			"/invitations",
		},
		{"GET", "/invitations/01993c3c-0000-7000-8000-000000000001"},
		{"POST", "/invitations/01993c3c-0000-7000-8000-000000000001/actions/accept"},
		{"POST", "/invitations/01993c3c-0000-7000-8000-000000000001/actions/reject"},
		{"POST", "/invitations/01993c3c-0000-7000-8000-000000000001/actions/revoke"},
		{
			"GET",
			"/vaults",
		},
		{"GET", "/vaults/01993c3c-0000-7000-8000-000000000001"},
		{"POST", "/vaults/01993c3c-0000-7000-8000-000000000001/actions/confirm-removal"},
		{"GET", "/accounts"},
		{"GET", "/accounts/01993c3c-0000-7000-8000-000000000001"},
		{"GET", "/transactions"},
		{"GET", "/transactions/01993c3c-0000-7000-8000-000000000001"},
		{"POST", "/transactions/01993c3c-0000-7000-8000-000000000001/actions/approve"},
		{"POST", "/transactions/01993c3c-0000-7000-8000-000000000001/actions/reject"},
		{"GET", "/audit-events"},
		{
			"GET",
			"/sessions/current",
		},
		{"DELETE", "/sessions/current"},
		{"POST", "/sessions/current/actions/verify-totp"},
		{"POST", "/sessions/current/actions/activate"},
		{"POST", "/me/totp/setup"},
		{"POST", "/me/totp/setup/actions/confirm"},
		{"POST", "/me/totp/actions/disable"},
		{"POST", "/me/actions/change-password"},
		{
			"GET",
			"/users",
		},
		{"GET", "/users/01993c3c-0000-7000-8000-000000000001"},
		{"POST", "/users"},
		{"POST", "/users/01993c3c-0000-7000-8000-000000000001/actions/reset-access"},
		{"POST", "/users/01993c3c-0000-7000-8000-000000000001/actions/delete"},
		{"GET", "/auth-settings"},
		{"PUT", "/auth-settings"},
	}
}
func TestEveryManagementOperationRequiresBearer(t *testing.T) {
	t.Parallel()
	fixture := newAuthHTTPFixture(t)
	for _, operation := range managementOperations() {
		reply := fixture.call(t, operation.method, operation.path, "", map[string]any{})
		require.Equal(t, 401, reply.status, operation.method+" "+operation.path)
		require.Equal(t, "auth.unauthorized", reply.body["code"])
	}
}
func TestRealHTTPRoleAndFlowMatrix(t *testing.T) {
	t.Parallel()
	fixture := newAuthHTTPFixture(t)
	owner := fixture.owner(t)
	for _, path := range []string{"/status", "/hub-pairing", "/hub-support", "/invitations", "/vaults", "/accounts", "/transactions", "/audit-events", "/users", "/auth-settings"} {
		require.Equal(t, 200, fixture.call(t, "GET", path, owner, nil).status, path)
	}
	bad := fixture.call(
		t,
		"POST",
		"/users",
		owner,
		map[string]any{"login": "Operator", "confirmation": passwordConfirmation("wrong-factor-canary")},
	)
	require.Equal(t, 401, bad.status)
	require.Equal(t, 200, fixture.call(t, "GET", "/sessions/current", owner, nil).status)
	created := fixture.call(
		t,
		"POST",
		"/users",
		owner,
		map[string]any{"login": "Operator", "confirmation": passwordConfirmation(ownerPassword)},
	)
	require.Equal(t, 201, created.status)
	user := authObject(t, created.item(t), "user")
	id := authString(t, user, "user_id")
	credentials := authObject(t, created.item(t), "credentials")
	temporary := authString(t, credentials, "temporary_password")
	conflict := fixture.call(
		t,
		"POST",
		"/users",
		owner,
		map[string]any{"login": "operator", "confirmation": passwordConfirmation(ownerPassword)},
	)
	require.Equal(t, 409, conflict.status)
	require.Equal(t, "user.login_conflict", conflict.body["code"])
	login := fixture.call(t, "POST", "/sessions", "", map[string]any{"login": "operator", "password": temporary})
	require.Equal(t, 201, login.status)
	limited := login.token(t)
	require.Equal(t, 403, fixture.call(t, "GET", "/vaults", limited, nil).status)
	require.Equal(t, 403, fixture.call(t, "GET", "/status", limited, nil).status)
	require.Equal(
		t,
		409,
		fixture.call(
			t,
			"POST",
			"/me/totp/setup/actions/confirm",
			limited,
			map[string]any{"setup_id": "01993c3c-0000-7000-8000-000000000001", "code": "000000"},
		).status,
	)
	activated := fixture.call(
		t,
		"POST",
		"/sessions/current/actions/activate",
		limited,
		map[string]any{"password": "permanent-operator-password"},
	)
	require.Equal(t, 200, activated.status)
	operator := activated.token(t)
	for _, path := range []string{"/status", "/vaults", "/accounts", "/transactions"} {
		require.Equal(t, 200, fixture.call(t, "GET", path, operator, nil).status)
	}
	ownerStatus := fixture.call(t, "GET", "/status", owner, nil).item(t)
	operatorStatus := fixture.call(t, "GET", "/status", operator, nil).item(t)
	delete(ownerStatus, "observed_at")
	delete(operatorStatus, "observed_at")
	require.Equal(t, ownerStatus, operatorStatus)
	for _, path := range []string{"/settings", "/hub-pairing", "/invitations", "/audit-events", "/users", "/users/" + id, "/auth-settings", "/invitations/" + id} {
		require.Equal(t, 403, fixture.call(t, "GET", path, operator, nil).status, path)
	}
	for _, operation := range []struct {
		path  string
		input any
	}{
		{"/hub-pairing/actions/begin", map[string]any{"enrollment_token": "invalid"}}, {"/hub-pairing/actions/confirm", nil}, {"/hub-pairing/actions/cancel", nil},
		{"/invitations/" + id + "/actions/accept", nil}, {"/invitations/" + id + "/actions/reject", nil},
		{"/users", map[string]any{"login": "Other", "confirmation": passwordConfirmation("permanent-operator-password")}},
	} {
		require.Equal(t, 403, fixture.call(t, "POST", operation.path, operator, operation.input).status, operation.path)
	}
	require.Equal(t, 403, fixture.call(t, "PUT", "/settings", operator, map[string]any{"name": "operator-name"}).status)
	require.Equal(t, 404, fixture.call(t, "POST", "/transactions/"+id+"/actions/approve", operator, nil).status)
	require.Equal(t, 404, fixture.call(t, "POST", "/transactions/"+id+"/actions/reject", operator, nil).status)
	reset := fixture.call(
		t,
		"POST",
		"/users/"+id+"/actions/reset-access",
		owner,
		map[string]any{"confirmation": passwordConfirmation(ownerPassword)},
	)
	require.Equal(t, 200, reset.status)
	require.Equal(t, 401, fixture.call(t, "GET", "/sessions/current", operator, nil).status)
	deleted := fixture.call(
		t,
		"POST",
		"/users/"+id+"/actions/delete",
		owner,
		map[string]any{"confirmation": passwordConfirmation(ownerPassword)},
	)
	require.Equal(t, 204, deleted.status)
	history := fixture.call(t, "GET", "/users/"+id, owner, nil)
	require.Equal(t, 200, history.status)
	require.Equal(t, "deleted", history.item(t)["status"])
	require.NotContains(t, history.item(t), "credentials")
	invalid := fixture.call(
		t,
		"POST",
		"/users/"+id+"/actions/reset-access",
		owner,
		map[string]any{"confirmation": passwordConfirmation(ownerPassword)},
	)
	require.Equal(t, 409, invalid.status)
	require.Equal(t, "user.state_invalid", invalid.body["code"])
}

func authString(t *testing.T, object map[string]any, key string) string {
	t.Helper()
	value, ok := object[key].(string)
	require.True(t, ok, "expected string field %s", key)

	return value
}
func authObject(t *testing.T, object map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := object[key].(map[string]any)
	require.True(t, ok, "expected object field %s", key)

	return value
}
