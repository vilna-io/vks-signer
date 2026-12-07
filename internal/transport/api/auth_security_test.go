package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
)

func TestRealHTTPActivityAndBodyLimits(t *testing.T) {
	t.Parallel()
	fixture := newAuthHTTPFixture(t)
	owner := fixture.owner(t)
	idle := func() time.Time {
		row, found, err := fixture.repo.GetSessionByVerifier(t.Context(), sha256.Sum256([]byte(owner)))
		require.NoError(t, err)
		require.True(t, found)

		return row.IdleExpiresAt
	}
	initial := idle()
	fixture.now.Add(60)
	require.Equal(t, 200, fixture.call(t, "GET", "/sessions/current", owner, nil).status)
	require.Equal(t, initial, idle())
	for _, headers := range [][]string{{""}, {"Active"}, {"active, active"}, {"active", "active"}} {
		require.Equal(t, 400, fixture.call(t, "GET", "/sessions/current", owner, nil, headers...).status)
		require.Equal(t, initial, idle())
	}
	require.Equal(t, 200, fixture.call(t, "GET", "/sessions/current", owner, nil, "active").status)
	renewed := idle()
	require.True(t, renewed.After(initial))
	fixture.now.Add(60)
	require.Equal(t, 204, fixture.call(t, "POST", "/hub-pairing/actions/cancel", owner, nil, "active").status)
	require.True(t, idle().After(renewed))
	// A valid escaped JSON password and confirmation can exceed 16 KiB.
	escaped := strings.Repeat(`\ud83d\ude00`, 1024)
	raw := `{"password":"` + escaped + `","confirmation":{"kind":"password","password":"` + escaped + `"}}`
	require.Greater(t, len(raw), 16<<10)
	require.Equal(t, 401, fixture.raw(t, "POST", "/me/actions/change-password", owner, strings.NewReader(raw)).status)
	oversized := `{"login":"owner","password":"` + strings.Repeat("x", 1<<20) + `"}`
	require.Equal(t, 400, fixture.raw(t, "POST", "/sessions", "", strings.NewReader(oversized)).status)
	require.Equal(
		t,
		400,
		fixture.call(
			t,
			"POST",
			"/sessions",
			"",
			map[string]any{"login": "owner", "password": strings.Repeat("x", 4097)},
		).status,
	)
	fixture.now.Add(int64(31 * time.Minute / time.Second))
	require.Equal(t, 401, fixture.call(t, "GET", "/sessions/current", owner, nil, "active").status)
}

// Losing the settings policy in the service projection must fail at the HTTP boundary.
func TestRealHTTPAuthenticatedPolicyWithoutFactor(t *testing.T) {
	t.Parallel()
	for _, policy := range []string{"optional", "disabled"} {
		t.Run(policy, func(t *testing.T) {
			t.Parallel()
			fixture := newAuthHTTPFixture(t)
			owner := fixture.owner(t)
			updated := fixture.call(t, "PUT", "/auth-settings", owner, map[string]any{
				"totp_policy": policy, "confirmation": passwordConfirmation(ownerPassword),
			})
			require.Equal(t, 200, updated.status)
			login := fixture.call(
				t,
				"POST",
				"/sessions",
				"",
				map[string]any{"login": "owner", "password": ownerPassword},
			)
			require.Equal(t, 201, login.status)
			assertAuthenticatedPolicy(t, login, policy)
			current := fixture.call(t, "GET", "/sessions/current", login.token(t), nil)
			require.Equal(t, 200, current.status)
			assertAuthenticatedPolicy(t, current, policy)
		})
	}
}

func assertAuthenticatedPolicy(t *testing.T, reply authHTTPReply, policy string) {
	t.Helper()
	require.Equal(t, "authenticated", reply.flow(t))
	item := reply.item(t)
	if session, ok := item["session"].(map[string]any); ok {
		item = session
	}
	require.Equal(t, policy, authObject(t, item, "flow")["totp_policy"])
}

func TestRealHTTPTOTPFlowsAndPolicy(t *testing.T) {
	t.Parallel()
	fixture := newAuthHTTPFixture(t)
	owner := fixture.owner(t)
	created := fixture.call(
		t,
		"POST",
		"/users",
		owner,
		map[string]any{"login": "Operator", "confirmation": passwordConfirmation(ownerPassword)},
	)
	require.Equal(t, 201, created.status)
	temporary := authString(t, authObject(t, created.item(t), "credentials"), "temporary_password")
	login := fixture.call(t, "POST", "/sessions", "", map[string]any{"login": "operator", "password": temporary})
	require.Equal(t, 201, login.status)
	activated := fixture.call(
		t,
		"POST",
		"/sessions/current/actions/activate",
		login.token(t),
		map[string]any{"password": "permanent-operator-password"},
	)
	require.Equal(t, 200, activated.status)
	setup := fixture.call(t, "POST", "/me/totp/setup", owner, nil)
	require.Equal(t, 201, setup.status)
	uri := authString(t, setup.item(t), "otpauth_uri")
	require.NotContains(t, setup.item(t), "qr")
	confirmed := fixture.call(
		t,
		"POST",
		"/me/totp/setup/actions/confirm",
		owner,
		map[string]any{
			"setup_id":     setup.item(t)["setup_id"],
			"code":         fixture.code(t, uri),
			"confirmation": passwordConfirmation(ownerPassword),
		},
	)
	require.Equal(t, 204, confirmed.status)
	require.Equal(t, 401, fixture.call(t, "GET", "/sessions/current", owner, nil).status)
	login = fixture.call(t, "POST", "/sessions", "", map[string]any{"login": "owner", "password": ownerPassword})
	require.Equal(t, "totp_required", login.flow(t))
	require.NotContains(t, authObject(t, authObject(t, login.item(t), "session"), "flow"), "totp_policy")
	limited := login.token(t)
	require.Equal(t, 403, fixture.call(t, "GET", "/status", limited, nil).status)
	require.Equal(
		t,
		401,
		fixture.call(
			t,
			"POST",
			"/sessions/current/actions/verify-totp",
			limited,
			map[string]any{"code": fixture.code(t, uri)},
		).status,
	)
	require.Equal(t, 200, fixture.call(t, "GET", "/sessions/current", limited, nil).status)
	fixture.now.Add(30)
	verified := fixture.call(
		t,
		"POST",
		"/sessions/current/actions/verify-totp",
		limited,
		map[string]any{"code": fixture.code(t, uri)},
	)
	require.Equal(t, 200, verified.status)
	owner = verified.token(t)
	fixture.now.Add(30)
	policy := fixture.call(
		t,
		"PUT",
		"/auth-settings",
		owner,
		map[string]any{
			"totp_policy":  "required",
			"confirmation": map[string]any{"kind": "totp", "code": fixture.code(t, uri)},
		},
	)
	require.Equal(t, 200, policy.status)
	require.Equal(t, 401, fixture.call(t, "GET", "/sessions/current", owner, nil).status)
	login = fixture.call(t, "POST", "/sessions", "", map[string]any{"login": "owner", "password": ownerPassword})
	require.Equal(t, "totp_required", login.flow(t))
	require.NotContains(t, authObject(t, authObject(t, login.item(t), "session"), "flow"), "totp_policy")
	fixture.now.Add(30)
	verified = fixture.call(
		t,
		"POST",
		"/sessions/current/actions/verify-totp",
		login.token(t),
		map[string]any{"code": fixture.code(t, uri)},
	)
	require.Equal(t, 200, verified.status)
	assertAuthenticatedPolicy(t, verified, "required")
	owner = verified.token(t)
	requiredCurrent := fixture.call(t, "GET", "/sessions/current", owner, nil)
	require.Equal(t, 200, requiredCurrent.status)
	assertAuthenticatedPolicy(t, requiredCurrent, "required")
	operatorLogin := fixture.call(
		t,
		"POST",
		"/sessions",
		"",
		map[string]any{"login": "operator", "password": "permanent-operator-password"},
	)
	require.Equal(t, "totp_setup_required", operatorLogin.flow(t))
	operator := operatorLogin.token(t)
	require.Equal(t, 403, fixture.call(t, "GET", "/status", operator, nil).status)
	require.Equal(t, 403, fixture.call(t, "GET", "/accounts", operator, nil).status)
	fixture.now.Add(30)
	policy = fixture.call(
		t,
		"PUT",
		"/auth-settings",
		owner,
		map[string]any{
			"totp_policy":  "optional",
			"confirmation": map[string]any{"kind": "totp", "code": fixture.code(t, uri)},
		},
	)
	require.Equal(t, 200, policy.status)
	retained := fixture.call(t, "GET", "/sessions/current", owner, nil)
	require.Equal(t, 200, retained.status)
	assertAuthenticatedPolicy(t, retained, "optional")
	require.Equal(t, "totp_setup_required", fixture.call(t, "GET", "/sessions/current", operator, nil).flow(t))
	setup = fixture.call(t, "POST", "/me/totp/setup", operator, nil)
	require.Equal(t, 201, setup.status)
	operatorURI := authString(t, setup.item(t), "otpauth_uri")
	confirmed = fixture.call(
		t,
		"POST",
		"/me/totp/setup/actions/confirm",
		operator,
		map[string]any{"setup_id": setup.item(t)["setup_id"], "code": fixture.code(t, operatorURI)},
	)
	require.Equal(t, 200, confirmed.status)
	assertAuthenticatedPolicy(t, confirmed, "optional")
	require.Equal(t, 401, fixture.call(t, "GET", "/sessions/current", operator, nil).status)
	current := fixture.call(t, "GET", "/sessions/current", confirmed.token(t), nil)
	require.Equal(t, 200, current.status)
	require.NotContains(t, current.item(t), "token")
	assertAuthenticatedPolicy(t, current, "optional")
}

//nolint:paralleltest // captures the process logger, as the existing logging suite does.
func TestAuthResponsesAndLogsDoNotDiscloseCredentials(t *testing.T) {
	previous := log.Logger
	var captured bytes.Buffer
	log.Logger = zerolog.New(&captured)
	t.Cleanup(func() { log.Logger = previous })
	fixture := newAuthHTTPFixture(t)
	owner := fixture.owner(t)
	unknown := fixture.call(
		t,
		"POST",
		"/sessions",
		"",
		map[string]any{"login": "unknown", "password": "password-canary"},
	)
	wrong := fixture.call(t, "POST", "/sessions", "", map[string]any{"login": "owner", "password": "password-canary"})
	require.Equal(t, 401, unknown.status)
	require.Equal(t, unknown.body, wrong.body)
	require.NotContains(t, wrong.body, "fields")
	created := fixture.call(
		t,
		"POST",
		"/users",
		owner,
		map[string]any{"login": "Deleted", "confirmation": passwordConfirmation(ownerPassword)},
	)
	require.Equal(t, 201, created.status)
	id := authString(t, authObject(t, created.item(t), "user"), "user_id")
	temporary := authString(t, authObject(t, created.item(t), "credentials"), "temporary_password")
	require.Equal(
		t,
		204,
		fixture.call(
			t,
			"POST",
			"/users/"+id+"/actions/delete",
			owner,
			map[string]any{"confirmation": passwordConfirmation(ownerPassword)},
		).status,
	)
	deleted := fixture.call(t, "POST", "/sessions", "", map[string]any{"login": "Deleted", "password": temporary})
	require.Equal(t, unknown.body, deleted.body)
	created = fixture.call(
		t,
		"POST",
		"/users",
		owner,
		map[string]any{"login": "Expired", "confirmation": passwordConfirmation(ownerPassword)},
	)
	require.Equal(t, 201, created.status)
	expiredTemporary := authString(t, authObject(t, created.item(t), "credentials"), "temporary_password")
	setup := fixture.call(t, "POST", "/me/totp/setup", owner, nil)
	require.Equal(t, 201, setup.status)
	uri := authString(t, setup.item(t), "otpauth_uri")
	fixture.now.Add(int64(25 * time.Hour / time.Second))
	expired := fixture.call(
		t,
		"POST",
		"/sessions",
		"",
		map[string]any{"login": "Expired", "password": expiredTemporary},
	)
	require.Equal(t, unknown.body, expired.body)
	for _, secret := range []string{owner, fixture.temporary, temporary, expiredTemporary, ownerPassword, "password-canary", uri} {
		require.NotContains(t, captured.String(), secret)
	}
}

func TestCanceledAuthenticationCannotCommitLater(t *testing.T) {
	t.Parallel()
	fixture := newAuthHTTPFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := fixture.service.CreateSession(
		ctx,
		authservice.CreateSessionDTO{Login: "owner", Password: []byte(fixture.temporary)},
	)
	require.ErrorIs(t, err, context.Canceled)
}

func TestAuthInvalidSyntaxDoesNotReflectSubmittedValues(t *testing.T) {
	t.Parallel()
	fixture := newAuthHTTPFixture(t)
	reply := fixture.raw(
		t,
		http.MethodPost,
		"/sessions",
		"",
		strings.NewReader(`{"login":"owner","password": "secret-canary",`),
	)
	require.Equal(t, 400, reply.status)
	encoded, err := json.Marshal(reply.body)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "secret-canary")
}
