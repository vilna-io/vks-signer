package account_test

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
)

// The mark is the key epoch of the node's acceptance row, and a node that
// accepted nothing has no mark.
func TestTheMarkIsTheKeyEpochOfTheAcceptanceRow(t *testing.T) {
	t.Parallel()

	require.False(t, account.MarkOf(nil).Valid, "no acceptance row gives no mark")
	require.Equal(t, null.From(uint64(0)), account.MarkOf(&account.Acceptance{KeyEpoch: 0}))
	require.Equal(t, null.From(uint64(5)), account.MarkOf(&account.Acceptance{KeyEpoch: 5}))
}

// A transfer names a key epoch above both the base's and the mark, at most
// TransferEpochWindow above the greater of them, and storable as an int64.
func TestCheckTransferEpoch(t *testing.T) {
	t.Parallel()

	none := null.Null[uint64]{}
	mark := null.From[uint64]

	cases := []struct {
		name     string
		keyEpoch uint64
		base     uint64
		mark     null.Null[uint64]
		admitted bool
	}{
		{"one above the base", 1, 0, none, true},
		{"the window's last epoch", 16, 0, none, true},
		{"the base's own epoch", 0, 0, none, false},
		{"one past the window", 17, 0, none, false},
		{"one above the mark", 5, 0, mark(4), true},
		{"the window's last epoch above the mark", 20, 0, mark(4), true},
		{"the mark's own epoch", 4, 0, mark(4), false},
		{"one past the window above the mark", 21, 0, mark(4), false},
		{"one above a base above the mark", 3, 2, mark(0), true},
		{"a base above the mark", 2, 2, mark(0), false},
		{"the greatest storable epoch within the window", math.MaxInt64, math.MaxInt64 - 1, none, true},
		{"the greatest storable epoch past the window", math.MaxInt64, math.MaxInt64 - 17, none, false},
		{"past the greatest storable epoch within the window", math.MaxInt64 + 1, math.MaxInt64 - 1, none, false},
		{"past the greatest storable epoch", math.MaxInt64 + 1, 0, none, false},
		{"a base at the greatest storable epoch", math.MaxInt64 + 1, math.MaxInt64, none, false},
		{"the greatest epoch above a base at the greatest storable epoch", math.MaxUint64, math.MaxInt64, none, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := account.CheckTransferEpoch(tc.keyEpoch, tc.base, tc.mark)
			if tc.admitted {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, account.ErrTransferEpochRefused)
		})
	}
}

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

// A hub attaches at most one proof of a spent key epoch per holder of the
// version, so the bound on the proofs a frame carries is the bound on the
// participants of a vault version.
func TestTheProofBoundIsTheParticipantBound(t *testing.T) {
	t.Parallel()

	require.Equal(t, accessrule.MaxParticipants, account.MaxSpentEpochProofs)
}
