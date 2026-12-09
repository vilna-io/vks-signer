package api_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"
	"go.opentelemetry.io/otel/codes"
	metricnoop "go.opentelemetry.io/otel/metric/noop"

	apihandlers "github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// TestGeneratedServerSpanEventCarriesDecodeErrorTextToday pins what the generated
// server puts on a span, once a tracer is handed to it, when a request body cannot
// be decoded. The server is built with the options NewHandler gives it plus the
// recording provider: NewHandler takes none, so the server falls back to the
// process global, which the signer's process leaves a no-op. ogen records the
// decode error after the error handler has answered, so the event carries the
// decoder's own text, which quotes a byte of the mistyped secret (password, TOTP
// code, enrollment token). The event type is the stable part (log pipelines key
// on it); the text is today's behaviour. The change that makes span events carry
// only the error's type flips the "leaks" column to absence and replaces this test
// with TestGeneratedServerSpansCarryNoErrorText.
func TestGeneratedServerSpanEventCarriesDecodeErrorTextToday(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		path  string
		body  string
		leaks string
	}{
		{
			name:  "a password of the wrong JSON type",
			path:  "/v1/sessions",
			body:  `{"login":"operator","password":912345678901}`,
			leaks: "unexpected byte",
		},
		{
			name:  "a TOTP code of the wrong JSON type",
			path:  "/v1/sessions/current/actions/activate",
			body:  `{"password":"a-new-password-0123","totp":{"code":912345}}`,
			leaks: "unexpected byte",
		},
		{
			name:  "an enrollment token of the wrong JSON type",
			path:  "/v1/hub-pairing/actions/begin",
			body:  `{"enrollment_token":912345678901}`,
			leaks: "unexpected byte",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sink := new(spanSink)

			handler := apihandlers.New(new(deps).complete(t))

			generated, err := oas.NewServer(handler, handler,
				oas.WithPathPrefix("/v1"),
				oas.WithNotFound(problem.NotFoundRoute),
				oas.WithErrorHandler(problem.ErrorHandler),
				oas.WithMeterProvider(metricnoop.NewMeterProvider()),
				oas.WithTracerProvider(recordingProvider{sink: sink}),
			)
			require.NoError(t, err)

			server := serve(t, apimiddleware.CaptureActivity(generated))

			got := do(t, server, http.MethodPost, tc.path, "application/json", tc.body)
			require.Equal(t, http.StatusBadRequest, got.status, got.body)

			recorded := sink.withEvents()
			require.Len(t, recorded, 1)
			// ogen sets a span status only for a response of 500 or above,
			// so a refused body leaves it unset today.
			require.Equal(t, codes.Unset, recorded[0].code)
			require.Len(t, recorded[0].events, 1)

			event := recorded[0].events[0]
			require.Equal(t, "exception", event.name)
			require.Equal(t, "*ogenerrors.DecodeRequestError", event.attrs["exception.type"])
			require.Contains(t, event.attrs["exception.message"], tc.leaks,
				"the decoder text on the span event is today's behaviour")
		})
	}
}
