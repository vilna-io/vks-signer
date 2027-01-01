//nolint:testpackage // tests the unexported backendError mapper and its sentinel table.
package cbmpc

import (
	"errors"
	"testing"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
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

		// The rows the operation decides. Signing and public-key extraction
		// hand cb-mpc a key blob, so an invalid parameter there is about the
		// blob; the DKG hands it none, so the same category there
		// must NOT claim to be about key material a ceremony creating a key
		// does not yet have.
		"an invalid parameter while signing": {
			opSign, badParam, mismatch, mpc.ErrPublicKeyMismatch,
		},
		"an invalid parameter reading a key": {
			opPublicKey, badParam, mismatch, mpc.ErrPublicKeyMismatch,
		},
		// A change of access: every failure of the library's own is the
		// library failing the run (TestAChangesLibraryFailureIsNoKeyMismatch).
		"an invalid parameter changing access": {
			opChangeAccess, badParam, mismatch, mpc.ErrLibraryFailed,
		},
		"a protocol failure changing access": {
			opChangeAccess, cbmpc.ErrProtocolFailure, ErrRefusedByBackend, mpc.ErrLibraryFailed,
		},
		"an invalid key share changing access": {
			opChangeAccess, cbmpc.ErrInvalidKeyShare, ErrInvalidBlob, mpc.ErrLibraryFailed,
		},
		"an unclassified failure changing access": {
			opChangeAccess, foreign, unclassified, mpc.ErrLibraryFailed,
		},
		"a network failure changing access":        {opChangeAccess, cbmpc.ErrNetworkFailure, ErrTransport, nil},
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

// The library's failure of a change of access never says the account's key
// differs: that is the node's own comparison of the new share's key with the
// base certificate's, and a failure that carried it would be recorded
// public_key_mismatch for a run whose key nobody compared. A failure at the
// wire is no failure of the library.
func TestAChangesLibraryFailureIsNoKeyMismatch(t *testing.T) {
	t.Parallel()

	for _, category := range []error{
		cbmpc.ErrInvalidParameter, cbmpc.ErrProtocolFailure, cbmpc.ErrInvalidKeyShare,
		cbmpc.ErrInvalidData, cbmpc.ErrInvalidSignature,
	} {
		got := backendError(opChangeAccess, category)

		require.ErrorIs(t, got, mpc.ErrLibraryFailed, "%v", category)
		require.NotErrorIs(t, got, mpc.ErrPublicKeyMismatch, "%v", category)
	}

	require.NotErrorIs(t, backendError(opChangeAccess, cbmpc.ErrTransportClosed), mpc.ErrLibraryFailed)
}

// A result of a change of access that fails the adapter's own checks after
// the library returned is the library failing the run, not a lost one: a
// session id of another length, and no share.
func TestAChangeResultThatFailsItsChecksIsALibraryFailure(t *testing.T) {
	t.Parallel()

	req := ChangeAccessRequest{Self: ids.NewSignerID()}

	for name, changed := range map[string]sessionShare{
		"a short session id": {keyBlob: []byte{0x01}, sessionID: make([]byte, 31)},
		"no share":           {keyBlob: nil, sessionID: make([]byte, librarySessionIDLen)},
	} {
		result, err := accessChanged(req, ecdsaSecp256k1{}, accessStructure{}, changed)

		require.ErrorIs(t, err, mpc.ErrLibraryFailed, name)
		require.NotErrorIs(t, err, mpc.ErrPublicKeyMismatch, name)
		returned := result.Material != nil
		require.False(t, returned, name)
	}
}
