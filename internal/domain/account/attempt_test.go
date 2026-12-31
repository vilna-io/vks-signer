package account_test

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
)

// A challenge is bounded before it is decoded, so the bound must admit the
// largest challenge the core validates: the longest key encoding of any
// profile, a key epoch of the widest value and a hash of the full length.
func TestAnActivationChallengeOfTheLargestSizeFits(t *testing.T) {
	t.Parallel()

	// The secp256k1 generator point, uncompressed: a public constant, and
	// the widest public key encoding a profile accepts.
	generator, err := hex.DecodeString("04" +
		"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
		"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
	require.NoError(t, err)

	profile, ok := keyprofile.For(protocol.SuiteCBMPCEcdsaMPACv1)
	require.True(t, ok)

	challenge := artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           uuid.Max,
		AccountManifestHash: "sha256:" + string(bytes.Repeat([]byte("f"), 64)),
		KeyEpoch:            math.MaxUint64,
		AttemptID:           uuid.Max,
		PublicKey:           generator,
		Nonce:               bytes.Repeat([]byte{0xff}, 32),
	}
	require.NoError(t, challenge.Validate(profile), "the challenge must be one the core accepts")

	require.LessOrEqual(t, len(challenge.Canonical()), account.MaxActivationChallengeCanonicalBytes)
}
