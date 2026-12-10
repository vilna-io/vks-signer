package api_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/codes"
)

// TestGeneratedServerSpansCarryNoErrorText pins what the generated server puts on a
// span when a request body cannot be decoded. ogen records the decode error after
// the error handler has answered, and the decoder's own text quotes a byte of the
// mistyped value (a password, a TOTP code, an enrollment token). NewHandler hands
// the server its tracer through httpchain.TypeOnlyErrors, so the exception event
// names the error's type and a fixed withheld text, and nothing of the body.
func TestGeneratedServerSpansCarryNoErrorText(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		path string
		body string
	}{
		{
			name: "a password of the wrong JSON type",
			path: "/v1/sessions",
			body: `{"login":"operator","password":912345678901}`,
		},
		{
			name: "a TOTP code of the wrong JSON type",
			path: "/v1/sessions/current/actions/activate",
			body: `{"password":"a-new-password-0123","totp":{"code":912345}}`,
		},
		{
			name: "an enrollment token of the wrong JSON type",
			path: "/v1/hub-pairing/actions/begin",
			body: `{"enrollment_token":912345678901}`,
		},
		{
			name: "a password of the wrong JSON type in a malformed document",
			path: "/v1/sessions",
			body: `{"login":"operator","password":912345678901,"extra":}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sink := new(spanSink)

			server := newTestServer(t, &deps{tracer: recordingProvider{sink: sink}})

			got := do(t, server, http.MethodPost, tc.path, "application/json", tc.body)
			require.Equal(t, http.StatusBadRequest, got.status, got.body)

			recorded := sink.withEvents()
			require.Len(t, recorded, 1)
			// ogen sets a span status only for a response of 500 or above, so a
			// refused body leaves it unset.
			require.Equal(t, codes.Unset, recorded[0].code)
			require.Len(t, recorded[0].events, 1)

			event := recorded[0].events[0]
			require.Equal(t, "exception", event.name)
			require.Equal(t, "*ogenerrors.DecodeRequestError", event.attrs["exception.type"])
			require.Equal(t, "error text withheld", event.attrs["exception.message"])

			for key, value := range event.attrs {
				require.NotContains(t, value, "unexpected byte", key)
				require.NotContains(t, value, "9123", key)
			}
		})
	}
}
