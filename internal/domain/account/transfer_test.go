package account_test

import (
	"bytes"
	"encoding/hex"
	"math"
	"slices"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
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

			err := account.CheckTransferEpoch(tc.keyEpoch, tc.base, tc.mark, nil, nil)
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

// floorSigners are the signers of the floor rule's tables, named so a case
// reads as its row.
type floorSigners struct {
	a, b, c, owner, oneA, oneB ids.SignerID
}

func newFloorSigners() floorSigners {
	return floorSigners{
		a: ids.NewSignerID(), b: ids.NewSignerID(), c: ids.NewSignerID(),
		owner: ids.NewSignerID(), oneA: ids.NewSignerID(), oneB: ids.NewSignerID(),
	}
}

// twoOfThree authorises a set holding two of a, b and c. It counts every
// entry it is given, so a rule that passed a signer twice would be caught
// authorising one holder's word.
func (s floorSigners) twoOfThree(signers []ids.SignerID) bool {
	held := 0

	for _, signer := range signers {
		if signer == s.a || signer == s.b || signer == s.c {
			held++
		}
	}

	return held >= 2
}

// ownerAndOne authorises a set holding the owner and one of oneA and oneB.
func (s floorSigners) ownerAndOne(signers []ids.SignerID) bool {
	return slices.Contains(signers, s.owner) &&
		(slices.Contains(signers, s.oneA) || slices.Contains(signers, s.oneB))
}

func spent(signer ids.SignerID, keyEpoch uint64) account.SpentEpoch {
	return account.SpentEpoch{Signer: signer, KeyEpoch: keyEpoch}
}

// The floor rises to the greatest of the floor, the greatest proof within one
// holder's reach above it, and the greatest epoch at or above which the
// proofs' signers form a set the access rule authorises.
func TestRaisedFloor(t *testing.T) {
	t.Parallel()

	sig := newFloorSigners()

	const reach = account.SpentEpochReach

	cases := []struct {
		name       string
		floor      uint64
		proofs     []account.SpentEpoch
		authorizes func([]ids.SignerID) bool
		want       uint64
	}{
		{"no proofs", 0, nil, sig.twoOfThree, 0},
		{"one holder above the floor", 0, []account.SpentEpoch{spent(sig.a, 5)}, sig.twoOfThree, 5},
		{"one holder at the floor", 7, []account.SpentEpoch{spent(sig.a, 7)}, sig.twoOfThree, 7},
		{"one holder below the floor", 7, []account.SpentEpoch{spent(sig.a, 3)}, sig.twoOfThree, 7},
		{"one holder at the edge of its reach", 0, []account.SpentEpoch{spent(sig.a, reach)}, sig.twoOfThree, reach},
		{"one holder past its reach", 0, []account.SpentEpoch{spent(sig.a, reach+1)}, sig.twoOfThree, 0},
		{
			"one holder's reach from a raised floor", 10,
			[]account.SpentEpoch{spent(sig.a, 10+reach), spent(sig.b, 5)}, sig.twoOfThree, 10 + reach,
		},
		{
			"an authorised set past one holder's reach", 0,
			[]account.SpentEpoch{spent(sig.a, 1<<40), spent(sig.b, 1<<40+5)}, sig.twoOfThree, 1 << 40,
		},
		{
			"the greatest authorised epoch past one holder's reach", 0,
			[]account.SpentEpoch{spent(sig.a, 1<<40+50), spent(sig.b, 1<<40+40), spent(sig.c, 1<<40+30)},
			sig.twoOfThree, 1<<40 + 40,
		},
		{
			"one holder's reach above an authorised set", 0,
			[]account.SpentEpoch{spent(sig.a, 50), spent(sig.b, 40), spent(sig.c, 30)}, sig.twoOfThree, 50,
		},
		{
			"a tie of an authorised set past one holder's reach", 0,
			[]account.SpentEpoch{spent(sig.a, 1<<40), spent(sig.b, 1<<40)}, sig.twoOfThree, 1 << 40,
		},
		{
			"an authorised set above one holder's reach", 0,
			[]account.SpentEpoch{spent(sig.a, 5), spent(sig.b, 1<<40), spent(sig.c, 1<<40)}, sig.twoOfThree, 1 << 40,
		},
		{
			"one holder's reach does not chain", 0,
			[]account.SpentEpoch{spent(sig.a, reach), spent(sig.oneA, 2*reach)}, sig.twoOfThree, reach,
		},
		{
			"one holder past its reach above a floor", 10,
			[]account.SpentEpoch{spent(sig.a, 10+reach+1)}, sig.twoOfThree, 10,
		},
		{
			"no access rule authorises no set", 0,
			[]account.SpentEpoch{spent(sig.a, 5), spent(sig.b, 1<<40), spent(sig.c, 1<<40)}, nil, 5,
		},
		{
			"one signer named twice", 0,
			[]account.SpentEpoch{spent(sig.a, 1<<40), spent(sig.a, 1<<40)}, sig.twoOfThree, 0,
		},
		{
			"a set the rule does not authorise", 0,
			[]account.SpentEpoch{spent(sig.oneA, 1<<40), spent(sig.oneB, 1<<40)}, sig.ownerAndOne, 0,
		},
		{
			"a set the rule authorises", 0,
			[]account.SpentEpoch{spent(sig.owner, 1<<40), spent(sig.oneB, 1<<40+1)}, sig.ownerAndOne, 1 << 40,
		},
		{
			"an authorised set at the greatest epoch", 0,
			[]account.SpentEpoch{spent(sig.a, math.MaxUint64), spent(sig.b, math.MaxUint64)},
			sig.twoOfThree, math.MaxUint64,
		},
		{
			"one holder far above the greatest storable floor", math.MaxInt64,
			[]account.SpentEpoch{spent(sig.a, math.MaxUint64)}, sig.twoOfThree, math.MaxInt64,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for _, order := range permutations(tc.proofs) {
				listed := slices.Clone(order)
				require.Equal(t, tc.want, account.RaisedFloor(tc.floor, order, tc.authorizes), "proofs %v", order)
				require.Equal(t, listed, order, "the rule leaves the caller's proofs in their order")
			}
		})
	}
}

// The window and the storable bound are judged from the floor the proofs
// raise, and an epoch the node cannot store is refused whatever they say.
func TestCheckTransferEpochWithProofs(t *testing.T) {
	t.Parallel()

	sig := newFloorSigners()

	none := null.Null[uint64]{}
	both := func(keyEpoch uint64) []account.SpentEpoch {
		return []account.SpentEpoch{spent(sig.a, keyEpoch), spent(sig.b, keyEpoch)}
	}

	cases := []struct {
		name     string
		keyEpoch uint64
		mark     null.Null[uint64]
		proofs   []account.SpentEpoch
		admitted bool
	}{
		{"one above the base without proofs", 1, none, nil, true},
		{"the window's last epoch without proofs", 16, none, nil, true},
		{"one past the window without proofs", 17, none, nil, false},
		{"one above a proof above the mark", 101, null.From[uint64](5), []account.SpentEpoch{spent(sig.a, 100)}, true},
		{
			"the window's last epoch above a proof",
			116,
			null.From[uint64](5),
			[]account.SpentEpoch{spent(sig.a, 100)},
			true,
		},
		{"a proof's own epoch", 100, null.From[uint64](5), []account.SpentEpoch{spent(sig.a, 100)}, false},
		{
			"one past the window above a proof",
			117,
			null.From[uint64](5),
			[]account.SpentEpoch{spent(sig.a, 100)},
			false,
		},
		{"zero under the greatest raised floor", 0, none, both(math.MaxUint64), false},
		{"one under the greatest raised floor", 1, none, both(math.MaxUint64), false},
		{
			"the greatest storable epoch under the greatest raised floor",
			math.MaxInt64,
			none,
			both(math.MaxUint64),
			false,
		},
		{"the greatest epoch under the greatest raised floor", math.MaxUint64, none, both(math.MaxUint64), false},
		{"the greatest storable epoch above a raised floor", math.MaxInt64, none, both(math.MaxInt64 - 15), true},
		{
			"past the greatest storable epoch above a raised floor",
			math.MaxInt64 + 1,
			none,
			both(math.MaxInt64 - 15),
			false,
		},
		{
			"the greatest epoch within the window of a raised floor",
			math.MaxUint64,
			none,
			both(math.MaxUint64 - 1),
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := account.CheckTransferEpoch(tc.keyEpoch, 0, tc.mark, tc.proofs, sig.twoOfThree)
			if tc.admitted {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, account.ErrTransferEpochRefused)
		})
	}
}
