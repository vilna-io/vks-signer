// THE FILENAME IS LOAD-BEARING. This is the one file in the package that is
// `package cbmpc` rather than `package cbmpc_test`, because what it tests --
// backendError and the sentinel table -- is unexported. golangci-lint's
// `testpackage` linter forbids exactly that, and it is on: `default: all` in
// .golangci.yaml enables it and the disable list does not name it. What lets
// this file through is the linter's DEFAULT skip-regexp, `(export|internal)_
// test\.go`, which matches this name and would not match, say,
// errormap_test.go. Renaming this file therefore turns a clean lint red, and
// the answer is to pick the other permitted name rather than to reach for an
// exclusion -- the user decides those, and none is needed here.
//
// The blank line below is deliberate: it keeps this out of the package's doc
// comment, which adapter.go owns.

package cbmpc

import (
	"errors"
	"testing"

	cbmpc "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/errorz"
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

		// The three rows the operation decides. Signing and public-key
		// extraction both hand cb-mpc a key blob, so an invalid parameter there
		// is about the blob; the DKG hands it none, so the same category there
		// must NOT claim to be about key material a ceremony creating a key
		// does not yet have.
		"an invalid parameter while signing": {
			opSign, badParam, mismatch, errorz.CeremonyPublicKeyMismatch,
		},
		"an invalid parameter reading a key": {
			opPublicKey, badParam, mismatch, errorz.CeremonyPublicKeyMismatch,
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
