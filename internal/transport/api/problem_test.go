package api_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ogen-go/ogen/validate"
	"github.com/stretchr/testify/require"

	apiproblem "github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

type problemBody struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// decoderLeaks are the fragments ogen's own message carries and this API does
// not return: the operation it was serving, the decoder it was inside, and the
// offset into the body it choked on.
func decoderLeaks() []string {
	return []string{"BeginHubPairing", "decode request", "application/json", "unexpected", " at "}
}

func decodeProblem(t *testing.T, body string) problemBody {
	t.Helper()

	var problem problemBody
	require.NoError(t, json.Unmarshal([]byte(body), &problem))

	return problem
}

// A rejected body is answered with a fixed sentence, not with the decoder's
// account of it. ogen's default writes that account: the operation, the decoder
// chain, the byte offset it choked on and a quoted byte of the input — on the
// one operation whose body carries an enrollment token.
//
// Every case below is a different shape of malformed input, because each one
// makes the decoder say something different, and the answer must not vary
// with it.
func TestRejectedRequestBodiesAnswerWithAFixedDetail(t *testing.T) {
	t.Parallel()

	const token = "vksenroll:v1:this-enrollment-token-must-never-be-echoed"

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	bodies := map[string]string{
		"a truncated document": `{"enrollment_token": "` + token + `"`,
		"a mistyped value":     `{"enrollment_token": 12345}`,
		"an unexpected field":  `{"enrollment_token": "` + token + `", "extra": 1}`,
		"an empty token":       `{"enrollment_token": ""}`,
		"not a document":       `not json at all ` + token,
	}

	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/begin", "application/json", body)

			require.Equal(t, http.StatusBadRequest, got.status)
			require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
			require.NotContains(t, got.body, token)

			problem := decodeProblem(t, got.body)
			require.Equal(t, http.StatusBadRequest, problem.Status)
			require.Equal(t, "request.invalid", problem.Code)
			require.Equal(t, "urn:vks:signer:error:request.invalid", problem.Type)
			require.Equal(t, "the request could not be decoded", problem.Detail,
				"the detail must be fixed, not the decoder's account of the body")

			for _, leak := range decoderLeaks() {
				require.NotContains(t, problem.Detail, leak)
			}
		})
	}
}

// A JSON content type is required exactly where the contract declares a body,
// and the generated server is what enforces it — this pins that the refusal
// reaches the client as a media-type answer rather than a decode failure.
func TestABodyOperationRefusesANonJSONContentType(t *testing.T) {
	t.Parallel()

	const token = "vksenroll:v1:this-enrollment-token-must-never-be-echoed"

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	got := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/begin",
		"text/plain", `{"enrollment_token": "`+token+`"}`)

	require.Equal(t, http.StatusUnsupportedMediaType, got.status)
	require.NotContains(t, got.body, token)
}

// A bodyless decision action is not gated on a content type: the action is
// fixed by the path, so there is no caller-controlled payload to type.
func TestBodylessActionsAreNotContentTypeGated(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	got := do(t, server, http.MethodPost, "/v1/hub-pairing/actions/cancel", "", "")

	require.Equal(t, http.StatusNoContent, got.status,
		"a bodyless action must be reached rather than refused on media type")
}

// An unroutable path answers as Problem+JSON like everything else, so a client
// never has to parse two error shapes from one API.
func TestUnroutablePathsAnswerAsProblems(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{identity: stubIdentity{metadata: testIdentity(t)}})

	got := do(t, server, http.MethodGet, "/v1/no-such-resource", "", "")

	require.Equal(t, http.StatusNotFound, got.status)
	require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")

	problem := decodeProblem(t, got.body)
	require.Equal(t, http.StatusNotFound, problem.Status)
	require.Equal(t, "request.not_found", problem.Code)
	// A string, not an object: the schema's URI is encoded by the contract's
	// own encoder rather than by reflection over net/url.URL.
	require.Equal(t, "urn:vks:signer:error:request.not_found", problem.Type)
}

// InvalidRequestProblem is the contract's 400 shape and nothing else, so the
// field-naming arm is keyed on the status as well as on the names.
//
// A validation error that classified as anything but 400 would otherwise be
// written as a body its own status does not declare. No such error exists on
// this surface today — ogen validates requests, not responses — which is
// exactly why the guard needs a test rather than a reader's confidence: the
// error below is one this test builds, and it maps to 500 by default.
func TestAValidationErrorOutsideTheBadRequestStatusCarriesNoFields(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()

	apiproblem.ErrorHandler(t.Context(), recorder,
		httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/v1/settings", nil),
		&validate.Error{Fields: []validate.FieldError{
			{Name: "max_accounts", Error: errors.New("fixture: a field the validator refused")},
		}})

	require.Equal(t, http.StatusInternalServerError, recorder.Code,
		"the fixture no longer classifies outside 400, so it proves nothing")
	require.NotContains(t, recorder.Body.String(), `"fields"`,
		"a problem shape the status does not declare carried field entries")
	require.NotContains(t, recorder.Body.String(), "max_accounts",
		"a refusal outside the 400 shape named a field anyway")
}
