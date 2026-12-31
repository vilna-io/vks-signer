package transfer_test

import (
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// A hub attaches at most one proof of a spent key epoch per holder of the
// version, so the bound on the proofs a frame carries is the bound on the
// participants of a vault version.
func TestTheProofBoundIsTheParticipantBound(t *testing.T) {
	t.Parallel()

	require.Equal(t, accessrule.MaxParticipants, transfer.MaxSpentEpochProofs)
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

// rule is the core's access rule of two of a, b and c.
func (s floorSigners) rule() accessrule.Rule {
	return accessrule.Rule{
		Required:  nil,
		Optional:  []accessrule.SignerID{s.a.UUID(), s.b.UUID(), s.c.UUID()},
		Threshold: 2,
	}
}

func spent(signer ids.SignerID, keyEpoch uint64) transfer.SpentEpoch {
	return transfer.SpentEpoch{Signer: signer, KeyEpoch: keyEpoch}
}

// The floor rises to the greatest of the floor, the greatest proof within one
// holder's reach above it, and the greatest key epoch at or above which the
// proofs' signers form a set the access rule authorises.
func TestRaisedFloor(t *testing.T) {
	t.Parallel()

	sig := newFloorSigners()

	const reach = transfer.SpentEpochReach

	cases := []struct {
		name       string
		floor      uint64
		proofs     []transfer.SpentEpoch
		authorizes func([]ids.SignerID) bool
		want       uint64
	}{
		{"no proofs", 0, nil, sig.twoOfThree, 0},
		{"one holder above the floor", 0, []transfer.SpentEpoch{spent(sig.a, 5)}, sig.twoOfThree, 5},
		{"one holder at the floor", 7, []transfer.SpentEpoch{spent(sig.a, 7)}, sig.twoOfThree, 7},
		{"one holder below the floor", 7, []transfer.SpentEpoch{spent(sig.a, 3)}, sig.twoOfThree, 7},
		{"one holder at the edge of its reach", 0, []transfer.SpentEpoch{spent(sig.a, reach)}, sig.twoOfThree, reach},
		{"one holder past its reach", 0, []transfer.SpentEpoch{spent(sig.a, reach+1)}, sig.twoOfThree, 0},
		{
			"one holder's reach from a raised floor", 10,
			[]transfer.SpentEpoch{spent(sig.a, 10+reach), spent(sig.b, 5)}, sig.twoOfThree, 10 + reach,
		},
		{
			"an authorised set past one holder's reach", 0,
			[]transfer.SpentEpoch{spent(sig.a, 1<<40), spent(sig.b, 1<<40+5)}, sig.twoOfThree, 1 << 40,
		},
		{
			"the greatest authorised key epoch past one holder's reach", 0,
			[]transfer.SpentEpoch{spent(sig.a, 1<<40+50), spent(sig.b, 1<<40+40), spent(sig.c, 1<<40+30)},
			sig.twoOfThree, 1<<40 + 40,
		},
		{
			"one holder's reach above an authorised set", 0,
			[]transfer.SpentEpoch{spent(sig.a, 50), spent(sig.b, 40), spent(sig.c, 30)}, sig.twoOfThree, 50,
		},
		{
			"a tie of an authorised set past one holder's reach", 0,
			[]transfer.SpentEpoch{spent(sig.a, 1<<40), spent(sig.b, 1<<40)}, sig.twoOfThree, 1 << 40,
		},
		{
			"an authorised set above one holder's reach", 0,
			[]transfer.SpentEpoch{spent(sig.a, 5), spent(sig.b, 1<<40), spent(sig.c, 1<<40)}, sig.twoOfThree, 1 << 40,
		},
		{
			"one holder's reach does not chain", 0,
			[]transfer.SpentEpoch{spent(sig.a, reach), spent(sig.oneA, 2*reach)}, sig.twoOfThree, reach,
		},
		{
			"one holder past its reach above a floor", 10,
			[]transfer.SpentEpoch{spent(sig.a, 10+reach+1)}, sig.twoOfThree, 10,
		},
		{
			"no access rule authorises no set", 0,
			[]transfer.SpentEpoch{spent(sig.a, 5), spent(sig.b, 1<<40), spent(sig.c, 1<<40)}, nil, 5,
		},
		{
			"one signer named twice", 0,
			[]transfer.SpentEpoch{spent(sig.a, 1<<40), spent(sig.a, 1<<40)}, sig.twoOfThree, 0,
		},
		{
			"a set the rule does not authorise", 0,
			[]transfer.SpentEpoch{spent(sig.oneA, 1<<40), spent(sig.oneB, 1<<40)}, sig.ownerAndOne, 0,
		},
		{
			"a set the rule authorises", 0,
			[]transfer.SpentEpoch{spent(sig.owner, 1<<40), spent(sig.oneB, 1<<40+1)}, sig.ownerAndOne, 1 << 40,
		},
		{
			"an authorised set at the greatest key epoch", 0,
			[]transfer.SpentEpoch{spent(sig.a, math.MaxUint64), spent(sig.b, math.MaxUint64)},
			sig.twoOfThree, math.MaxUint64,
		},
		{
			"one holder far above the greatest storable floor", math.MaxInt64,
			[]transfer.SpentEpoch{spent(sig.a, math.MaxUint64)}, sig.twoOfThree, math.MaxInt64,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for _, order := range permutations(tc.proofs) {
				listed := slices.Clone(order)
				require.Equal(t, tc.want, transfer.RaisedFloor(tc.floor, order, tc.authorizes), "proofs %v", order)
				require.Equal(t, listed, order, "the rule leaves the caller's proofs in their order")
			}
		})
	}
}

// The window starts at the greater of the base's key epoch and the node's
// greatest acceptance, rises with the valid proofs under the core's access
// rule of the manifest's version, and ends EpochWindow above the floor,
// never above the greatest storable key epoch.
func TestWindow(t *testing.T) {
	t.Parallel()

	sig := newFloorSigners()
	accepted := func(keyEpoch uint64) *uint64 { return &keyEpoch }
	proofs := func(pairs ...transfer.SpentEpoch) *transfer.VerifiedProofs {
		listed := make([]pairing.SignedArtifact, 0, len(pairs))
		for _, pair := range pairs {
			listed = append(listed, validProof(pair.Signer, pair.KeyEpoch))
		}

		return transfer.VerifyProofs(listed, checkProof)
	}

	cases := []struct {
		name             string
		base             uint64
		greatestAccepted *uint64
		proofs           *transfer.VerifiedProofs
		floor, ceiling   uint64
	}{
		{"the base alone", 3, nil, nil, 3, 19},
		{"the node's acceptance above the base", 3, accepted(10), nil, 10, 26},
		{"the node's acceptance below the base", 3, accepted(1), nil, 3, 19},
		{
			// Another attempt at a key epoch the node accepted is judged by
			// the window: that key epoch is the floor, and lies outside it.
			"another attempt at an accepted key epoch", 0, accepted(5), nil, 5, 21,
		},
		{
			"another holder's proof admits the next key epoch", 0, nil,
			proofs(spent(sig.b, 16)), 16, 32,
		},
		{
			"a signing set's proofs carry the floor beyond one holder's reach", 0, nil,
			proofs(spent(sig.a, 1<<40), spent(sig.b, 1<<40+3)), 1 << 40, 1<<40 + 16,
		},
		{
			"one holder's word is capped at its reach", 0, nil,
			proofs(spent(sig.b, transfer.SpentEpochReach+1)), 0, 16,
		},
		{
			// The node's own acceptance, carried as a proof, counts beside
			// another holder's like any other proof.
			"the node's own acceptance counts as a proof", 0, accepted(0),
			proofs(spent(sig.a, 1<<40), spent(sig.c, 1<<40)), 1 << 40, 1<<40 + 16,
		},
		{"a proof that raises nothing", 7, nil, proofs(spent(sig.b, 4)), 7, 23},
		{
			"the ceiling saturates at the greatest storable key epoch",
			math.MaxInt64 - 3,
			nil,
			nil,
			math.MaxInt64 - 3,
			math.MaxInt64,
		},
		{"a floor at the greatest storable key epoch", math.MaxInt64, nil, nil, math.MaxInt64, math.MaxInt64},
		{
			"a floor past the greatest storable key epoch", 0, nil,
			proofs(spent(sig.a, math.MaxUint64), spent(sig.b, math.MaxUint64)), math.MaxUint64, math.MaxInt64,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			floor, ceiling := transfer.Window(tc.base, tc.greatestAccepted, tc.proofs, sig.rule())
			require.Equal(t, tc.floor, floor, "floor")
			require.Equal(t, tc.ceiling, ceiling, "ceiling")
		})
	}
}

// permutations lists every order of items, so a case shows a rule does not
// depend on the order its input is listed in.
func permutations[T any](items []T) [][]T {
	if len(items) <= 1 {
		return [][]T{append([]T(nil), items...)}
	}

	var result [][]T

	for i := range items {
		rest := make([]T, 0, len(items)-1)
		rest = append(rest, items[:i]...)
		rest = append(rest, items[i+1:]...)

		for _, tail := range permutations(rest) {
			result = append(result, append([]T{items[i]}, tail...))
		}
	}

	return result
}
