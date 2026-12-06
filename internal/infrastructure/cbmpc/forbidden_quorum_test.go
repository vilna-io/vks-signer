package cbmpc_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/secp256k1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// TestForbiddenQuorumCannotSign verifies cryptographic access enforcement.
// For owner AND 1-of(limits, manager), limits and manager together cannot sign.
//
// An authorized quorum first signs the same digest using the same material and
// transport, and its signature is independently verified. This distinguishes
// access refusal from a generally broken signing path. The forbidden quorum
// must fail before sending any protocol frame.
//
// Expected E_INSUFFICIENT diagnostics may appear on stderr; they do not mean
// the test failed. mise run test:quorum repeats the proof ten times without
// suppressing native diagnostics.
func TestForbiddenQuorumCannotSign(t *testing.T) {
	t.Parallel()

	roster := demoRoster()
	shares := runDKG(t, roster, demoRule())

	controlQuorum := []ids.SignerID{roster[owner], roster[limits]}
	controlDigest := digestOf("forbidden quorum control")

	control := runSign(t, shares, controlQuorum, demoRule(), []chain.SigningRequest{
		{Index: 0, Message: controlDigest[:], Label: "control"},
	})

	for i, err := range control.errs {
		if err != nil {
			require.FailNow(t, "assertion failed", "control quorum %s: SignDigests: %v", controlQuorum[i], err)
		}
	}

	// Guarded rather than indexed blind: a routing regression that returned a
	// nil error with no signatures would otherwise panic the test binary on
	// an out-of-range index, which under -count=10 discards the remaining
	// runs and turns the test output into a panic trace instead of one red
	// test. ErrSignatureRouting makes this unreachable today; the check is
	// for the evidence's robustness, not today's correctness.
	if len(control.sigs[0]) != 1 {
		require.FailNow(
			t,
			"assertion failed",
			"the control quorum returned %d signatures for 1 digest",
			len(control.sigs[0]),
		)
	}

	err := secp256k1.Verify(shares[roster[owner]].PublicKey, controlDigest, control.sigs[0][0].Value)
	if err != nil {
		require.FailNow(t, "assertion failed", "the control quorum's signature does not verify: %v", err)
	}

	// The counter's liveness has to be a fact of THIS test, not borrowed from
	// one outside the test:quorum -run filter: TestSignDigestsAnswersEveryDigestOnceUnderAMinimalQuorum
	// pins run.sent > 0 too, but it is not part of what mise run
	// test:quorum runs. Without this, deleting mesh.Send's counter
	// entirely would leave "the forbidden set exchanged 0 messages" trivially
	// true for the wrong reason, and the suite would stay green.
	if control.sent == 0 {
		require.FailNow(
			t,
			"assertion failed",
			"the control quorum's session carried no messages; the mesh is not counting",
		)
	}

	forbidden := []ids.SignerID{roster[limits], roster[manager]}
	run := runSign(t, shares, forbidden, demoRule(), []chain.SigningRequest{
		{Index: 0, Message: messageOf("vks forbidden quorum probe"), Label: "transaction"},
	})

	for i, err := range run.errs {
		if err == nil {
			require.FailNow(t, "assertion failed", "%s produced a signature as part of the forbidden set", forbidden[i])
		}

		// ErrRefusedByBackend and not merely "some error": the sentinel is
		// what says the run died INSIDE the protocol rather than at the wire
		// or on an argument this adapter checked (see its own comment for
		// what the sentinel can and cannot narrow to).
		if !errors.Is(err, cbmpc.ErrRefusedByBackend) {
			require.Fail(
				t,
				"assertion failed",
				"%s refused with %v, want %v",
				forbidden[i],
				err,
				cbmpc.ErrRefusedByBackend,
			)
		}

		// Assert the explicit access-refusal classification, not the absence of a
		// key-consistency error.
		if errors.Is(err, cbmpc.ErrKeyMaterialMismatch) {
			require.Fail(
				t,
				"assertion failed",
				"%s refused with %v, which is the key-consistency refusal and not the access "+
					"structure's",
				forbidden[i],
				err,
			)
		}

		if !errors.Is(err, mpc.ErrForbiddenQuorum) {
			require.Fail(t, "assertion failed", "%s refused with %v, want it to carry %v",
				forbidden[i], err, mpc.ErrForbiddenQuorum)
		}

		if len(run.sigs[i]) != 0 {
			require.Fail(
				t,
				"assertion failed",
				"%s returned %d signatures as part of the forbidden set",
				forbidden[i],
				len(run.sigs[i]),
			)
		}
	}

	if run.sent != 0 {
		require.Fail(t, "assertion failed", "the forbidden set exchanged %d messages before being refused", run.sent)
	}
}

// TestAuthorizedQuorumsSign is the control that gives the test above its
// meaning, run for BOTH minimal quorums rather than one: {owner,limits} and
// {owner,manager} each have to sign, or "the forbidden set alone cannot"
// would be indistinguishable from "nothing can".
//
// Each subtest runs its OWN DKG rather than sharing one key: the two
// quorums both include owner, and running them concurrently against a single
// owner Material would read the same secretbuf.Buf from two signing sessions
// at once. A fresh key per subtest sidesteps the question rather than
// resting on an assumption about the native library's read concurrency.
func TestAuthorizedQuorumsSign(t *testing.T) {
	t.Parallel()

	quorums := []struct {
		name  string
		index int
	}{
		{"owner+limits", limits},
		{"owner+manager", manager},
	}

	for _, tc := range quorums {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			roster := demoRoster()
			shares := runDKG(t, roster, demoRule())
			quorum := []ids.SignerID{roster[owner], roster[tc.index]}

			digest := digestOf("authorized quorum: " + tc.name)
			run := runSign(t, shares, quorum, demoRule(), []chain.SigningRequest{
				{Index: 0, Message: digest[:], Label: "transaction"},
			})

			for i, err := range run.errs {
				if err != nil {
					require.FailNow(t, "assertion failed", "%s: SignDigests: %v", quorum[i], err)
				}
			}

			sig := run.sigs[0][0].Value

			err := secp256k1.Verify(shares[roster[owner]].PublicKey, digest, sig)
			if err != nil {
				require.FailNow(t, "assertion failed", "signature does not verify: %v", err)
			}

			// low-S is already proven by the Verify call above -- it rejects
			// high-S itself, so !low below can never fire while that check
			// precedes it. The IsLowS call stays anyway: it is the check
			// that keeps proving this property if Verify's own malleability
			// rejection is ever loosened or removed, and the brief asks for
			// both explicitly.
			low, err := secp256k1.IsLowS(sig)
			if err != nil {
				require.FailNow(t, "assertion failed", "IsLowS: %v", err)
			}

			if !low {
				require.Fail(
					t,
					"assertion failed",
					"signature is not low-S; cb-mpc is expected to normalise before returning",
				)
			}

			_, err = secp256k1.RecoverParity(shares[roster[owner]].PublicKey, digest, sig)
			if err != nil {
				require.Fail(t, "assertion failed", "no recovery id in {0,1} yields the account key: %v", err)
			}
		})
	}
}
