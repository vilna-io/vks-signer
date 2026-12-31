//nolint:testpackage // tests the unexported backendError mapper and its sentinel table.
package cbmpc

import (
	"errors"
	"testing"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
)

// Check native error categories independently of message text and include the
// operation: invalid parameters identify material mismatch only when that
// operation passes a key blob. DKG must not receive that classification.
//
// The adapter also exposes domain tags for access refusal and key mismatch.
// When updating cb-mpc-go, inspect its category declarations: an added category
// falls back to ErrBackendUnclassified until this mapping is updated.
func TestBackendErrorMapsEveryCategoryCbMpcGoDeclares(t *testing.T) {
	t.Parallel()

	foreign := errors.New("something that is not a cb-mpc-go category at all")

	unclassified := ErrBackendUnclassified
	badParam := cbmpc.ErrInvalidParameter
	mismatch := ErrKeyMaterialMismatch

	cases := map[string]struct {
		op             mpcOperation
		category       error
		sentinel       error
		classification error
	}{
		"a network failure":          {opKeygen, cbmpc.ErrNetworkFailure, ErrTransport, nil},
		"a closed transport":         {opSign, cbmpc.ErrTransportClosed, ErrTransport, nil},
		"a closed session":           {opSign, cbmpc.ErrSessionClosed, ErrTransport, nil},
		"an invalid key share":       {opPublicKey, cbmpc.ErrInvalidKeyShare, ErrInvalidBlob, nil},
		"invalid serialized data":    {opSign, cbmpc.ErrInvalidData, ErrInvalidBlob, nil},
		"a protocol failure":         {opSign, cbmpc.ErrProtocolFailure, ErrRefusedByBackend, mpc.ErrForbiddenQuorum},
		"an invalid signature":       {opSign, cbmpc.ErrInvalidSignature, unclassified, nil},
		"a category nobody declared": {opSign, foreign, unclassified, nil},

		// The rows the operation decides. Signing, public-key extraction
		// and a change of access hand cb-mpc a key blob, so an invalid
		// parameter there is about the blob; the DKG hands it none, so the
		// same category there
		// must NOT claim to be about key material a ceremony creating a key
		// does not yet have.
		"an invalid parameter while signing": {
			opSign, badParam, mismatch, mpc.ErrPublicKeyMismatch,
		},
		"an invalid parameter reading a key": {
			opPublicKey, badParam, mismatch, mpc.ErrPublicKeyMismatch,
		},
		"an invalid parameter changing access": {
			opChangeAccess, badParam, mismatch, mpc.ErrPublicKeyMismatch,
		},
		"a protocol failure changing access": {
			opChangeAccess, cbmpc.ErrProtocolFailure, ErrRefusedByBackend, mpc.ErrForbiddenQuorum,
		},
		"an invalid parameter with no blob passed": {opKeygen, badParam, unclassified, nil},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := backendError(tc.op, tc.category)

			if !errors.Is(got, tc.sentinel) {
				require.Fail(t, "assertion failed", "%v became %v, want it to carry %v", tc.category, got, tc.sentinel)
			}

			// The original stays in the chain. Nothing is summarised away:
			// cb-mpc-go's error carries the operation name and a numeric code
			// an operator may need, and a caller that wants to test for the
			// category directly still can.
			if !errors.Is(got, tc.category) {
				require.Fail(
					t,
					"assertion failed",
					"%v became %v, which no longer carries the category it came from",
					tc.category,
					got,
				)
			}

			if tc.classification == nil {
				return
			}

			if !errors.Is(got, tc.classification) {
				require.Fail(t, "assertion failed", "%v became %v, want it to also carry %v",
					tc.category, got, tc.classification)
			}
		})
	}
}

// The read of a share's own public part runs under no quorum, so a protocol
// failure there is the backend refusing the call and never a refused quorum.
func TestAnOwnPublicShareProtocolFailureIsNoRefusedQuorum(t *testing.T) {
	t.Parallel()

	got := backendError(opOwnPublicShare, cbmpc.ErrProtocolFailure)

	require.ErrorIs(t, got, ErrRefusedByBackend)
	require.ErrorIs(t, got, cbmpc.ErrProtocolFailure)
	require.NotErrorIs(t, got, mpc.ErrForbiddenQuorum)
}
