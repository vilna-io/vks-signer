//nolint:testpackage // exercises the unexported errorFromRelayCode and relayCodeFor mapping and the errSessionSuperseded sentinel.
package announcementresponder

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// TestRelayCodeForCoversEveryClassifiedCause checks that each classified local
// cause maps to a wire code whose reverse mapping preserves its classification.
func TestRelayCodeForCoversEveryClassifiedCause(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		cause          error
		want           pairing.ErrorCode
		classification error
	}{
		"an undecodable envelope": {
			cause: pairing.ErrUndecodableFrame, want: pairing.ErrorInvalidEnvelope,
			classification: errorz.CeremonyInvalidEnvelope,
		},
		"a stale attempt":     {errorz.CeremonyStaleAttempt, pairing.ErrorStaleAttempt, errorz.CeremonyStaleAttempt},
		"an expired ceremony": {errorz.CeremonyExpired, pairing.ErrorAttemptExpired, errorz.CeremonyExpired},
		"a replayed envelope": {
			errorz.CeremonyEnvelopeReplay, pairing.ErrorEnvelopeReplay, errorz.CeremonyEnvelopeReplay,
		},
		"lost native state": {
			errorz.CeremonyNativeStateLost, pairing.ErrorNativeStateLost, errorz.CeremonyNativeStateLost,
		},
		"a public key mismatch": {
			errorz.CeremonyPublicKeyMismatch, pairing.ErrorPublicKeyMismatch, errorz.CeremonyPublicKeyMismatch,
		},
		"a superseded session": {errSessionSuperseded, pairing.ErrorSessionPreempted, errSessionSuperseded},
		"an unsupported protocol": {
			errorz.CeremonyUnsupportedProtocol, pairing.ErrorUnsupportedProtocol, errorz.CeremonyUnsupportedProtocol,
		},
		"an identity mismatch": {
			errorz.CeremonyIdentityMismatch, pairing.ErrorIdentityMismatch, errorz.CeremonyIdentityMismatch,
		},
		"a terminal account": {
			errorz.AccountStateInvalid, pairing.ErrorAccountStateInvalid, errorz.AccountStateInvalid,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := relayCodeFor(tc.cause)
			require.Equal(t, tc.want, got, "relayCodeFor(%v)", tc.cause)

			reverse := errorFromRelayCode(got)
			require.ErrorIs(t, reverse, tc.classification,
				"errorFromRelayCode(%s) does not carry the classification relayCodeFor started from", got)
		})
	}
}

// TestRelayCodeForUnknownErrorMapsToControlOverload is the fallback half:
// an error this package cannot classify answers the retryable code, never an
// attempt- or session-terminal one, so an unclassified local fault never
// teaches the Hub the wrong lesson about work that may just need a retry.
func TestRelayCodeForUnknownErrorMapsToControlOverload(t *testing.T) {
	t.Parallel()

	got := relayCodeFor(errors.New("a failure this table has never seen"))

	require.Equal(t, pairing.ErrorControlOverload, got)
}

// TestErrorFromRelayCodeCoversEveryDeclaredCode walks pairing.ErrorCodes(),
// the package's own completeness list, so a code added there without a case
// here fails this test rather than falling through a switch silently.
func TestErrorFromRelayCodeCoversEveryDeclaredCode(t *testing.T) {
	t.Parallel()

	for _, code := range pairing.ErrorCodes() {
		t.Run(code.String(), func(t *testing.T) {
			t.Parallel()

			err := errorFromRelayCode(code)

			//nolint:exhaustive // the default arm is the answer for every code besides the three named specially.
			switch code {
			case pairing.ErrorControlOverload, pairing.ErrorUnsupportedMessage:
				require.NoError(t, err, "a condition that ends nothing must not become a Go error")
			case pairing.ErrorUnspecified:
				// Dead on the wire (hubclient.decodeErrorCode refuses it
				// before a frame reaches here); the defensive answer is
				// still pinned, so a change to the fallback is deliberate.
				require.ErrorIs(t, err, errorz.BackendFailure)
			default:
				require.Error(t, err, "%s must classify to something", code)
			}
		})
	}
}

// TestErrorFromRelayCodeUnknownCodeMapsToInternal pins the defensive answer
// for a code this build does not declare: errorz.BackendFailure, rather than a
// cause a caller might mistake for a real verdict. The session logs such a
// code without asking for a cause, so this is the answer for a caller that
// does.
func TestErrorFromRelayCodeUnknownCodeMapsToInternal(t *testing.T) {
	t.Parallel()

	err := errorFromRelayCode(pairing.ErrorCode(255))

	require.ErrorIs(t, err, errorz.BackendFailure)
}
