package api_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// refusingAuth is the boundary fixture's bearer check plus an operation set
// that fails with err, so each local auth sentinel can be answered through the
// real server on the operations a status depends on.
type refusingAuth struct {
	boundaryAuth

	err error
}

func (a refusingAuth) GetUser(context.Context, auth.Principal, auth.UserID) (view.AuthUserView, error) {
	return view.AuthUserView{}, a.err
}

func (a refusingAuth) ResetUser(
	context.Context, auth.Principal, auth.UserID, auth.Confirmation,
) (view.AuthCredentialsIssuedView, error) {
	return view.AuthCredentialsIssuedView{}, a.err
}

func (a refusingAuth) DeleteUser(context.Context, auth.Principal, auth.UserID, auth.Confirmation) error {
	return a.err
}

func (a refusingAuth) GetSettings(context.Context, auth.Principal) (view.AuthSettingsView, error) {
	return view.AuthSettingsView{}, a.err
}

// TestAuthSentinelsAnswerTheirPublicOutcome pins what each of the nine local
// auth outcomes is answered on the wire, on the operations that share their
// classification, and the two meanings of the state conflict: resetting or
// deleting a user answers user.state_invalid, every other operation
// auth.state_conflict. The application classifies each refusal (the
// authservice test pins that); the outcome is its public answer, and its
// status and code are the contract's.
func TestAuthSentinelsAnswerTheirPublicOutcome(t *testing.T) {
	t.Parallel()

	userID := "01993c3c-0000-7000-8000-0000000000b1"
	confirmation := `{"confirmation":{"kind":"password","password":"correct horse battery"}}`

	type call struct {
		name, method, path, body string
	}

	read := call{"get a user", http.MethodGet, "/v1/users/" + userID, ""}
	settings := call{"read the authentication settings", http.MethodGet, "/v1/auth-settings", ""}
	reset := call{"reset a user", http.MethodPost, "/v1/users/" + userID + "/actions/reset-access", confirmation}
	remove := call{"delete a user", http.MethodPost, "/v1/users/" + userID + "/actions/delete", confirmation}

	cases := []struct {
		outcome error
		ops     []call
		status  int
		code    string
	}{
		{errorz.AuthUnauthorized, []call{read, settings, reset, remove}, 401, "auth.unauthorized"},
		{errorz.AuthForbidden, []call{read, settings, reset, remove}, 403, "auth.forbidden"},
		{errorz.RequestInvalid, []call{read, settings, reset, remove}, 400, "request.invalid"},
		{errorz.AuthStateConflict, []call{read, settings}, 409, "auth.state_conflict"},
		{errorz.UserStateInvalid, []call{reset, remove}, 409, "user.state_invalid"},
		{errorz.AuthPolicyInvalid, []call{read, settings, reset, remove}, 422, "auth.policy_invalid"},
		{errorz.AuthPasswordInvalid, []call{read, settings, reset, remove}, 422, "auth.password_invalid"},
		{errorz.UserLoginConflict, []call{read, settings, reset, remove}, 409, "user.login_conflict"},
		{errorz.UserNotFound, []call{read, settings, reset, remove}, 404, "user.not_found"},
		{errorz.UserOwnerProtected, []call{read, settings, reset, remove}, 422, "user.owner_protected"},
	}

	for _, tc := range cases {
		for _, operation := range tc.ops {
			t.Run(tc.code+" on "+operation.name, func(t *testing.T) {
				t.Parallel()

				server := newTestServer(t, &deps{auth: refusingAuth{
					boundaryAuth: boundaryAuth{AuthService: nil, t: t},
					err:          werr.Wrapf(tc.outcome, "handling authentication operation"),
				}})

				got := do(t, server, operation.method, operation.path, "application/json", operation.body)

				require.Equal(t, tc.status, got.status, got.body)
				require.Contains(t, got.body, `"code":"`+tc.code+`"`, got.body)
			})
		}
	}
}

// TestActivityHeaderRefusalBytes pins the refusal a malformed activity header
// answers before the generated security hook can renew the session: the exact
// problem body, its media type and no bearer challenge.
func TestActivityHeaderRefusalBytes(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/status", nil)
	require.NoError(t, err)

	request.Header.Set("Authorization", "Bearer boundary-fixture")
	request.Header.Set("X-Signer-Activity", "not-active")

	result, err := server.Client().Do(request)
	require.NoError(t, err)

	payload, err := io.ReadAll(result.Body)
	require.NoError(t, err)
	require.NoError(t, result.Body.Close())

	require.Equal(t, http.StatusBadRequest, result.StatusCode)
	require.Equal(t, "application/problem+json", result.Header.Get("Content-Type"))
	require.Equal(t, "no-store", result.Header.Get("Cache-Control"))
	require.Empty(t, result.Header.Get("WWW-Authenticate"))
	require.JSONEq(t, `{"type":"urn:vks:signer:error:request.invalid","title":"Bad Request","status":400,
		"code":"request.invalid","detail":"the request could not be decoded"}`, string(payload))
}

// TestCORSDeployedAnswersAreKept pins the CORS slot and the answers the service
// keeps for now: a preflight answers 204 for every origin, an allowlisted one
// with the allow headers and any other without them, `Vary: Origin` rides
// every response, and a preflight is never logged or shed.
func TestCORSDeployedAnswersAreKept(t *testing.T) {
	t.Parallel()

	preflight := func(t *testing.T, server *httptest.Server, origin string) response {
		t.Helper()

		request, err := http.NewRequestWithContext(t.Context(), http.MethodOptions, server.URL+"/v1/status", nil)
		require.NoError(t, err)

		if origin != "" {
			request.Header.Set("Origin", origin)
		}

		result, err := server.Client().Do(request)
		require.NoError(t, err)

		defer func() { require.NoError(t, result.Body.Close()) }()

		return response{status: result.StatusCode, header: result.Header, body: ""}
	}

	t.Run("O6(b): a preflight from an origin off the allowlist answers 204 without permission", func(t *testing.T) {
		t.Parallel()

		server := newTestServer(t, &deps{})
		result := preflight(t, server, "https://not-allowed.example")

		require.Equal(t, http.StatusNoContent, result.status, "O6(b): the preflight is answered for any origin")
		require.Empty(t, result.header.Values("Access-Control-Allow-Origin"))
		require.Empty(t, result.header.Values("Access-Control-Allow-Methods"))
		require.Equal(t, []string{"Origin"}, result.header.Values("Vary"))
		require.Equal(t, "no-store", result.header.Get("Cache-Control"))
	})

	t.Run("a preflight without an origin answers 204", func(t *testing.T) {
		t.Parallel()

		result := preflight(t, newTestServer(t, &deps{}), "")

		require.Equal(t, http.StatusNoContent, result.status)
		require.Equal(t, []string{"Origin"}, result.header.Values("Vary"))
	})

	t.Run("a preflight is answered while every slot is taken", func(t *testing.T) {
		t.Parallel()

		hold, entered := make(chan struct{}), make(chan struct{})

		var releaseOnce sync.Once

		release := func() { releaseOnce.Do(func() { close(hold) }) }

		defer release()

		server := newTestServer(t, &deps{
			identity:    stubIdentity{metadata: testIdentity(t), hold: hold, entered: entered},
			maxInFlight: 1,
		})

		done := make(chan error, 1)

		go func() {
			request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/status", nil)
			request.Header.Set("Authorization", "Bearer boundary-fixture")

			resp, err := server.Client().Do(request)
			if err == nil {
				err = resp.Body.Close()
			}

			done <- err
		}()

		<-entered

		shed := do(t, server, http.MethodGet, "/v1/status", "", "")
		answered := preflight(t, server, "https://signer.example")

		release()
		require.NoError(t, <-done)

		require.Equal(t, http.StatusServiceUnavailable, shed.status)
		require.Equal(t, http.StatusNoContent, answered.status, "a preflight is never shed")
	})
}

// TestUpdateSettingsFailureBytes pins the exact answer of the failing paths of
// a settings update, so a change in how the two writes are committed cannot
// change what a manager reads: the name refusal, the range refusal naming
// max_accounts, and the range refusal that follows a name that was accepted.
func TestUpdateSettingsFailureBytes(t *testing.T) {
	t.Parallel()

	const rangeBody = `{"type":"urn:vks:signer:error:signer.settings_invalid","title":"Bad Request",` +
		`"status":400,"code":"signer.settings_invalid",` +
		`"detail":"the settings value is outside its accepted range",` +
		`"fields":[{"name":"max_accounts","reason":"the settings value is outside its accepted range"}]}`

	const nameBody = `{"type":"urn:vks:signer:error:signer.name_invalid","title":"Bad Request",` +
		`"status":400,"code":"signer.name_invalid",` +
		`"detail":"the signer name does not satisfy the naming rules"}`

	cases := []struct {
		name     string
		body     string
		settings *stubSettings
		want     string
	}{
		{
			"the name is refused", `{"name":"bad"}`,
			&stubSettings{writeErr: werr.Wrap(errorz.SignerNameInvalid)}, nameBody,
		},
		{
			"the range is refused", `{"max_accounts":500}`,
			&stubSettings{maxErr: werr.Wrap(errorz.SignerSettingsInvalid)}, rangeBody,
		},
		{
			"the range is refused after the name was accepted", `{"name":"ok","max_accounts":500}`,
			&stubSettings{maxErr: werr.Wrap(errorz.SignerSettingsInvalid)}, rangeBody,
		},
		{
			"the name is refused before the range is tried", `{"name":"bad","max_accounts":500}`,
			&stubSettings{writeErr: werr.Wrap(errorz.SignerNameInvalid)}, nameBody,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			server := newTestServer(t, &deps{settings: tc.settings})

			got := do(t, server, http.MethodPut, "/v1/settings", "application/json", tc.body)

			require.Equal(t, http.StatusBadRequest, got.status)
			require.Equal(t, "application/problem+json", got.header.Get("Content-Type"))
			require.JSONEq(t, tc.want, got.body)
		})
	}
}

// TestUnclassifiedFailureBytes pins the answer to an error nothing classified:
// the signer's own defect, with a curated detail and never the error's text.
func TestUnclassifiedFailureBytes(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{settings: &stubSettings{err: werr.Wrap(errors.New("secret internal detail"))}})

	got := do(t, server, http.MethodGet, "/v1/settings", "", "")

	require.Equal(t, http.StatusInternalServerError, got.status)
	require.NotContains(t, got.body, "secret internal detail")
	require.JSONEq(t, `{"type":"urn:vks:signer:error:backend.failure","title":"Internal Server Error",`+
		`"status":500,"code":"backend.failure","detail":"internal error"}`, got.body)
}

// TestBeginHubPairingWithoutANameBytes pins the 422 an unnamed signer is
// answered when it starts a pairing, and that no enrollment is begun.
func TestBeginHubPairingWithoutANameBytes(t *testing.T) {
	t.Parallel()

	pairingStub := &stubPairing{}
	server := newTestServer(t, &deps{pairing: pairingStub})

	got := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/begin", "application/json",
		`{"enrollment_token":"token"}`)

	require.Equal(t, http.StatusUnprocessableEntity, got.status)
	require.JSONEq(t, `{"type":"urn:vks:signer:error:signer.name_required","title":"Unprocessable Entity",`+
		`"status":422,"code":"signer.name_required","detail":"name this signer before pairing it with a Hub"}`,
		got.body)
	require.Empty(t, pairingStub.begun, "an unnamed signer never reaches the enrollment")
}

// TestStatusAnswerBytes pins the status projection's JSON for a named, unpaired
// signer: the field set, their order and the fixed texts, with the one moving
// timestamp read back and checked for recency.
func TestStatusAnswerBytes(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{
		identity: stubIdentity{metadata: testIdentity(t)},
		settings: testNamedSettings(),
	})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")

	require.Equal(t, http.StatusOK, got.status)

	observed := decodeStatus(t, got.body).Item.ObservedAt
	require.WithinDuration(t, time.Now(), observed, time.Minute)
	require.Zero(t, observed.Nanosecond()%int(time.Millisecond), "observed_at is cut to the millisecond")
	require.Equal(t, "no-store", got.header.Get("Cache-Control"))
	require.JSONEq(t, `{"item":{"state":"ready","signer_id":"`+testSignerID+`","name":"signer-01",`+
		`"identity_fingerprint":"`+testIdentityFingerprint+`",`+
		`"encryption_fingerprint":"`+testEncryptionFingerprint+`",`+
		`"pairing_state":"unpaired","hub_name":"","hub_name_status":"",`+
		`"observed_at":"`+observed.UTC().Format(time.RFC3339Nano)+`"}}`, got.body)
}
