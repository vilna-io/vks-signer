package api_test

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// An unpaired signer is a state with a name, not an empty object and not a
// 404: the manager's first screen asks this question before anything exists.
func TestGetHubPairingReportsAnUnpairedSigner(t *testing.T) {
	t.Parallel()

	_, client := newServerAndClient(t, &deps{})

	answer, err := client.GetHubPairing(t.Context(), oas.GetHubPairingParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.HubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, oas.UnpairedHubPairingHubPairing, got.Item.Type)
	require.Equal(t, oas.UnpairedHubPairingStateUnpaired, got.Item.UnpairedHubPairing.State)
}

// The pending attempt is visible on this read, because it is the projection
// the manager compares before confirming.
func TestGetHubPairingReportsThePendingAttempt(t *testing.T) {
	t.Parallel()

	pending := testPendingPairing(t)
	_, client := newServerAndClient(t, &deps{pairing: &stubPairing{pending: pending}})

	answer, err := client.GetHubPairing(t.Context(), oas.GetHubPairingParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.HubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, oas.PendingHubPairingHubPairing, got.Item.Type)

	item := got.Item.PendingHubPairing
	require.Equal(t, pending.HubID.UUID(), item.HubID)
	require.Equal(t, pending.IdentityPublicKey, item.IdentityPublicKey)
	require.Equal(t, oas.Fingerprint(pending.IdentityFingerprint), item.IdentityFingerprint)
	require.Equal(t, oas.EnrollmentChallenge(pending.Challenge), item.Challenge)
	require.Equal(t, pending.Endpoint, item.Endpoint.Host)
	require.Equal(t, "grpcs", item.Endpoint.Scheme,
		"the relay endpoint must survive its own contract's uri format")
	require.Equal(t, pending.ExpiresAt, item.ExpiresAt)
}

// A committed pairing wins over anything still pending: the singleton is the
// answer once it exists.
func TestGetHubPairingReportsTheCommittedSingletonOverAPendingAttempt(t *testing.T) {
	t.Parallel()

	committed := testPairing(t)
	_, client := newServerAndClient(t, &deps{
		pairing: &stubPairing{value: committed, pending: testPendingPairing(t)},
	})

	answer, err := client.GetHubPairing(t.Context(), oas.GetHubPairingParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.HubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, oas.PairedHubPairingHubPairing, got.Item.Type)

	item := got.Item.PairedHubPairing
	require.Equal(t, committed.HubID.UUID(), item.HubID)
	require.Equal(t, committed.IdentityPublicKey, item.IdentityPublicKey)
	require.Equal(t, oas.Fingerprint(committed.IdentityFingerprint), item.IdentityFingerprint)
	require.Equal(t, committed.Endpoint, item.Endpoint.Host)
	require.Equal(t, "grpcs", item.Endpoint.Scheme)
	require.Equal(t, committed.PairedAt, item.PairedAt)
}

// The status projection learns the pending state from the same place: an
// attempt in this process's memory, which is the only place it exists.
func TestStatusReportsAPendingConfirmation(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{
		identity: stubIdentity{metadata: testIdentity(t)},
		pairing:  &stubPairing{pending: testPendingPairing(t)},
	})

	got := do(t, server, http.MethodGet, "/v1/status", "", "")
	require.Equal(t, http.StatusOK, got.status)
	require.Equal(t, "pending_confirmation", decodeStatus(t, got.body).Item.PairingState)
}

// Begin hands the application the token exactly as the manager pasted it and
// answers with the projection to confirm — never with the credential.
func TestBeginHubPairingForwardsTheTokenAndAnswersTheProjection(t *testing.T) {
	t.Parallel()

	const token = "vksenroll:v1:HOSTILE-TOKEN-THAT-MUST-NEVER-BE-ECHOED"

	pending := testPendingPairing(t)
	stub := &stubPairing{pending: pending}
	server, client := newServerAndClient(t, &deps{pairing: stub, settings: testNamedSettings()})

	answer, err := client.BeginHubPairing(
		t.Context(),
		&oas.BeginHubPairingRequest{EnrollmentToken: token},
		oas.BeginHubPairingParams{},
	)
	require.NoError(t, err)

	got, ok := answer.(*oas.BeginHubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, []string{token}, stub.begun)
	require.Equal(t, pending.HubID.UUID(), got.Item.HubID)

	raw := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/begin", "application/json",
		`{"enrollment_token":"`+token+`"}`)
	require.Equal(t, http.StatusOK, raw.status)
	require.NotContains(t, raw.body, token, "the response echoed the enrollment token")
}

// An unnamed signer must return signer.name_required (422) before calling
// pairing or consuming the enrollment token.
func TestBeginHubPairingRefusesAnUnnamedSigner(t *testing.T) {
	t.Parallel()

	stub := &stubPairing{pending: testPendingPairing(t)}
	_, client := newServerAndClient(t, &deps{pairing: stub})

	answer, err := client.BeginHubPairing(
		t.Context(),
		&oas.BeginHubPairingRequest{EnrollmentToken: "vksenroll:v1:any-token"},
		oas.BeginHubPairingParams{},
	)
	require.NoError(t, err)

	problem, ok := answer.(*oas.PreconditionProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusUnprocessableEntity, problem.Status)
	require.Equal(t, "signer.name_required", problem.Code)
	require.Empty(t, stub.begun, "the token must not reach the pairing exchange unnamed")
}

// The named state and only the named state unlocks the exchange — the row,
// once created, has no operation that removes it. This is the paired bookend
// of the refusal above, pinned so the refusal is known to be about absence,
// not about any property of the name.
func TestBeginHubPairingAcceptsANamedSigner(t *testing.T) {
	t.Parallel()

	stub := &stubPairing{pending: testPendingPairing(t)}
	_, client := newServerAndClient(t, &deps{pairing: stub, settings: testNamedSettings()})

	answer, err := client.BeginHubPairing(
		t.Context(),
		&oas.BeginHubPairingRequest{EnrollmentToken: "vksenroll:v1:valid-token"},
		oas.BeginHubPairingParams{},
	)
	require.NoError(t, err)

	_, ok := answer.(*oas.BeginHubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, []string{"vksenroll:v1:valid-token"}, stub.begun)
}

// Confirm is bodyless and answers with the committed singleton.
func TestConfirmHubPairingIsBodylessAndAnswersTheCommittedPairing(t *testing.T) {
	t.Parallel()

	committed := testPairing(t)
	_, client := newServerAndClient(t, &deps{pairing: &stubPairing{value: committed}})

	answer, err := client.ConfirmHubPairing(t.Context(), oas.ConfirmHubPairingParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.HubPairingResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, oas.PairedHubPairingHubPairing, got.Item.Type)
	require.Equal(t, committed.HubID.UUID(), got.Item.PairedHubPairing.HubID)
}

// Cancel is bodyless, answers 204 and is idempotent — including with nothing
// pending, which is what a manager pressing it twice does.
func TestCancelHubPairingIsBodylessAndIdempotent(t *testing.T) {
	t.Parallel()

	stub := &stubPairing{}
	_, client := newServerAndClient(t, &deps{pairing: stub})

	for range 3 {
		answer, err := client.CancelHubPairing(t.Context(), oas.CancelHubPairingParams{})
		require.NoError(t, err)

		_, ok := answer.(*oas.CancelHubPairingNoContent)
		require.True(t, ok, "unexpected response %T", answer)
	}

	require.Equal(t, 3, stub.cancels)
}

// Each pairing refusal becomes the contract response its class calls for, with
// the code an operator acts on. A single 500 for all of them would make a
// malformed token indistinguishable from a substituted Hub identity.
//
// Most fakes raise the dual form the pairing service raises — the errorz
// sentinel beside the domain one. The two plain-wrapped cases are not a
// leftover: ErrTokenRefused and ErrIdentityRejected arrive exactly that way
// from the enrollment adapter (infrastructure/hubenrollment), with no errorz
// half at all, and these two cases pin that the refusal arms still answer in
// the dot-form vocabulary through their own per-arm fallback rather than
// answering an unclassified 500.
func TestPairingRefusalsBecomeTheirContractResponses(t *testing.T) {
	t.Parallel()

	beginCases := map[string]struct {
		failure error
		status  int
		code    string
	}{
		"a malformed token": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingTokenMalformed, pairing.ErrTokenMalformed),
				"parsing the enrollment token",
			),
			status: http.StatusBadRequest, code: "pairing.token_malformed",
		},
		"a token the Hub refused": {
			failure: werr.Wrapf(pairing.ErrTokenRefused, "refused"),
			status:  http.StatusBadRequest, code: "pairing.token_refused",
		},
		"a signer that is already paired": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingAlreadyPaired, pairing.ErrAlreadyPaired),
				"this signer is already paired with a Hub",
			),
			status: http.StatusConflict, code: "pairing.already_paired",
		},
		"a different attempt already pending": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingAlreadyPending, pairing.ErrEnrollmentPending),
				"a different Hub pairing is already pending confirmation",
			),
			status: http.StatusConflict, code: "pairing.already_pending",
		},
		"a Hub answering another relay address": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingHubRelayMismatch, pairing.ErrHubSubstitution),
				"the Hub answered from a relay the token does not name",
			),
			status: http.StatusConflict, code: "pairing.hub_relay_mismatch",
		},
		"a Hub that cannot be reached": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingHubUnavailable, pairing.ErrHubUnavailable),
				"dialing the Hub",
			),
			status: http.StatusServiceUnavailable,
			code:   "pairing.hub_unavailable",
		},
	}

	for name, testCase := range beginCases {
		t.Run("begin with "+name, func(t *testing.T) {
			t.Parallel()

			server := newTestServer(t, &deps{
				pairing:  &stubPairing{beginErr: testCase.failure},
				settings: testNamedSettings(),
			})

			got := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/begin", "application/json",
				`{"enrollment_token":"vksenroll:v1:whatever"}`)

			require.Equal(t, testCase.status, got.status)
			require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
			require.Contains(t, got.body, `"code":"`+testCase.code+`"`)
			require.Contains(t, got.body, `"status":`+itoa(testCase.status))
		})
	}

	confirmCases := map[string]struct {
		failure error
		status  int
		code    string
	}{
		"nothing pending": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingNotPending, pairing.ErrNoPendingEnrollment),
				"no Hub pairing is pending confirmation",
			),
			status: http.StatusUnprocessableEntity, code: "pairing.not_pending",
		},
		"an expired attempt": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingExpired, pairing.ErrEnrollmentExpired),
				"the pending Hub pairing has expired",
			),
			status: http.StatusUnprocessableEntity, code: "pairing.expired",
		},
		"a substituted identity": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingHubKeyMismatch, pairing.ErrHubSubstitution),
				"the Hub completed the enrollment with a different identity public key",
			),
			status: http.StatusConflict, code: "pairing.hub_key_mismatch",
		},
		"a rejected signer identity": {
			failure: werr.Wrapf(pairing.ErrIdentityRejected, "rejected"),
			status:  http.StatusConflict, code: "pairing.identity_rejected",
		},
		"a pairing committed meanwhile": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingAlreadyPaired, pairing.ErrAlreadyPaired),
				"this signer is already paired with a Hub",
			),
			status: http.StatusConflict, code: "pairing.already_paired",
		},
		"a token the Hub disowned before confirm": {
			failure: werr.Wrapf(pairing.ErrTokenRefused, "refused"),
			status:  http.StatusUnprocessableEntity, code: "pairing.token_refused",
		},
		"a Hub that cannot be reached": {
			failure: werr.Wrapf(
				errors.Join(errorz.PairingHubUnavailable, pairing.ErrHubUnavailable),
				"dialing the Hub",
			),
			status: http.StatusServiceUnavailable,
			code:   "pairing.hub_unavailable",
		},
	}

	for name, testCase := range confirmCases {
		t.Run("confirm with "+name, func(t *testing.T) {
			t.Parallel()

			server := newTestServer(t, &deps{pairing: &stubPairing{confirmErr: testCase.failure}})

			got := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/confirm", "", "")

			require.Equal(t, testCase.status, got.status)
			require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
			require.Contains(t, got.body, `"code":"`+testCase.code+`"`)
		})
	}
}

// Every refusal this API produces answers with a status the operation's own
// contract declares, and with a code that agrees with it. A code naming an
// authentication failure on an API with no authentication, riding a 400, is
// what this pins against.
func TestEveryPairingRefusalUsesADeclaredStatus(t *testing.T) {
	t.Parallel()

	// Every failure each operation can actually produce, against the statuses
	// its own contract entry declares. An unclassified failure legitimately
	// rides the contract's `default` response and is not in this table; what
	// is in it is everything this service decides for itself.
	beginStatuses := []int{
		http.StatusBadRequest, http.StatusConflict,
		http.StatusUnprocessableEntity, http.StatusServiceUnavailable,
	}
	confirmStatuses := []int{
		http.StatusConflict, http.StatusUnprocessableEntity, http.StatusServiceUnavailable,
	}

	// The two plain-wrapped entries are the enrollment adapter's raise form
	// (no errorz half); everything else is the pairing service's dual form.
	cases := []struct {
		path     string
		statuses []int
		failures []error
	}{
		{
			path: "/v1/hub-pairing/actions/begin", statuses: beginStatuses,
			failures: []error{
				werr.Wrapf(
					errors.Join(errorz.PairingTokenMalformed, pairing.ErrTokenMalformed),
					"parsing the enrollment token",
				),
				werr.Wrapf(pairing.ErrTokenRefused, "refused"),
				werr.Wrapf(
					errors.Join(errorz.PairingAlreadyPaired, pairing.ErrAlreadyPaired),
					"this signer is already paired with a Hub",
				),
				werr.Wrapf(
					errors.Join(errorz.PairingAlreadyPending, pairing.ErrEnrollmentPending),
					"a different Hub pairing is already pending confirmation",
				),
				werr.Wrapf(
					errors.Join(errorz.PairingExpired, pairing.ErrEnrollmentExpired),
					"the pending Hub pairing has expired",
				),
				werr.Wrapf(
					errors.Join(errorz.PairingHubRelayMismatch, pairing.ErrHubSubstitution),
					"the Hub answered from a relay the token does not name",
				),
				werr.Wrapf(errors.Join(errorz.PairingHubUnavailable, pairing.ErrHubUnavailable), "dialing the Hub"),
			},
		},
		{
			path: "/v1/hub-pairing/actions/confirm", statuses: confirmStatuses,
			failures: []error{
				werr.Wrapf(
					errors.Join(errorz.PairingNotPending, pairing.ErrNoPendingEnrollment),
					"no Hub pairing is pending confirmation",
				),
				werr.Wrapf(
					errors.Join(errorz.PairingExpired, pairing.ErrEnrollmentExpired),
					"the pending Hub pairing has expired",
				),
				werr.Wrapf(
					errors.Join(errorz.PairingHubKeyMismatch, pairing.ErrHubSubstitution),
					"the Hub completed the enrollment with a different identity public key",
				),
				werr.Wrapf(pairing.ErrIdentityRejected, "rejected"),
				werr.Wrapf(
					errors.Join(errorz.PairingAlreadyPaired, pairing.ErrAlreadyPaired),
					"this signer is already paired with a Hub",
				),
				werr.Wrapf(pairing.ErrTokenRefused, "refused"),
				werr.Wrapf(errors.Join(errorz.PairingHubUnavailable, pairing.ErrHubUnavailable), "dialing the Hub"),
			},
		},
	}

	for _, testCase := range cases {
		for _, failure := range testCase.failures {
			server := newTestServer(t, &deps{
				pairing:  &stubPairing{beginErr: failure, confirmErr: failure},
				settings: testNamedSettings(),
			})

			body, contentType := "", ""
			if strings.HasSuffix(testCase.path, "begin") {
				body, contentType = `{"enrollment_token":"vksenroll:v1:whatever"}`, "application/json"
			}

			got := do(t, server, http.MethodPost, testCase.path, contentType, body)

			require.Contains(t, testCase.statuses, got.status,
				"%v on %s answered %d, which that operation does not declare",
				failure, testCase.path, got.status)
			require.Contains(t, got.body, `"status":`+itoa(got.status),
				"the problem body must agree with the status line")
		}
	}
}

// No pairing response, of any kind, carries the credential that produced it —
// including the refusals, whose application errors are built here with the
// token embedded on purpose.
//
// The guarantee this pins is now structural rather than checked: every detail
// a refusal writes is a registry sentinel's curated constant, and an
// unclassified failure renders backend.failure's constant through the default
// response, so the only text that could have carried the credential — the
// error's own message — no longer reaches the wire anywhere on this surface.
func TestNoPairingResponseEverCarriesTheToken(t *testing.T) {
	t.Parallel()

	const token = "vksenroll:v1:HOSTILE-TOKEN-THAT-MUST-NEVER-BE-ECHOED"

	// An application error that carries the token is not something this
	// service builds — the pairing service is tested for exactly that — but
	// the error chain is hostile here on purpose, so the pin holds whatever
	// a raise site does with its message.
	hostile := werr.Wrapf(errorz.PairingTokenMalformed, "the token %s is malformed", token)

	cases := map[string]struct {
		method string
		path   string
		body   string
		deps   *deps
	}{
		// The begin cases below name the signer: an unnamed one is answered
		// by the settings precondition before the pairing service is asked
		// anything, so without the row these cases would pass vacuously off
		// a refusal that never saw the token.
		"begin refusing": {
			method: http.MethodPost, path: "/v1/hub-pairing/actions/begin",
			body: `{"enrollment_token":"` + token + `"}`,
			deps: &deps{pairing: &stubPairing{beginErr: hostile}, settings: testNamedSettings()},
		},
		// The prefix is public; everything after it is the secret. A message
		// that quotes only the body has published the credential just as
		// surely as one that quotes the whole token, and the whole-token
		// comparison alone would let it through.
		"begin refusing with only the token's body in the message": {
			method: http.MethodPost, path: "/v1/hub-pairing/actions/begin",
			body: `{"enrollment_token":"` + token + `"}`,
			deps: &deps{pairing: &stubPairing{
				beginErr: werr.Wrapf(
					errorz.PairingTokenMalformed,
					"the body %s is malformed",
					strings.TrimPrefix(token, "vksenroll:v1:"),
				),
			}, settings: testNamedSettings()},
		},
		"begin succeeding": {
			method: http.MethodPost, path: "/v1/hub-pairing/actions/begin",
			body: `{"enrollment_token":"` + token + `"}`,
			deps: &deps{pairing: &stubPairing{pending: testPendingPairing(t)}, settings: testNamedSettings()},
		},
		"begin with a body the decoder rejects": {
			method: http.MethodPost, path: "/v1/hub-pairing/actions/begin",
			body: `{"enrollment_token":` + `"` + token + `"` + `,`,
			deps: &deps{},
		},
		"begin with the token in the wrong type": {
			method: http.MethodPost, path: "/v1/hub-pairing/actions/begin",
			body: `{"enrollment_token":["` + token + `"]}`,
			deps: &deps{},
		},
		"the pairing read": {
			method: http.MethodGet, path: "/v1/hub-pairing",
			deps: &deps{pairing: &stubPairing{pending: testPendingPairing(t)}},
		},
		"the status read": {
			method: http.MethodGet, path: "/v1/status",
			deps: &deps{
				identity: stubIdentity{metadata: testIdentity(t)},
				pairing:  &stubPairing{pending: testPendingPairing(t)},
			},
		},
		// Confirm is bodyless: this process holds no token at that point, so
		// what it can guarantee is that it adds nothing. That the pairing
		// service never builds a message carrying the credential is proven
		// where the message is built, not here.
		"begin failing unclassified": {
			method: http.MethodPost, path: "/v1/hub-pairing/actions/begin",
			body: `{"enrollment_token":"` + token + `"}`,
			deps: &deps{pairing: &stubPairing{
				beginErr: werr.Wrapf(errors.New("unreachable"), "reading the singleton while redeeming %s", token),
			}, settings: testNamedSettings()},
		},
		"confirm refusing": {
			method: http.MethodPost, path: "/v1/hub-pairing/actions/confirm",
			deps: &deps{pairing: &stubPairing{
				confirmErr: werr.Wrapf(
					errors.Join(errorz.PairingHubKeyMismatch, pairing.ErrHubSubstitution),
					"the Hub completed the enrollment with a different identity public key",
				),
			}},
		},
	}

	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := newTestServer(t, testCase.deps)

			contentType := ""
			if testCase.body != "" {
				contentType = "application/json"
			}

			got := do(t, server, testCase.method, testCase.path, contentType, testCase.body)

			require.NotContains(t, got.body, token, "a response carried the enrollment token")
			require.NotContains(t, got.body, "HOSTILE-TOKEN-THAT-MUST-NEVER-BE-ECHOED",
				"a response carried the token's payload")
		})
	}
}

func itoa(value int) string {
	return strconv.Itoa(value)
}
