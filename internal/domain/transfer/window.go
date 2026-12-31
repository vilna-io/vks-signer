package transfer

import (
	"cmp"
	"math"
	"slices"

	"github.com/vilna-io/vks-core/accessrule"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// EpochWindow is how far above its floor a change may name its key epoch. It
// bounds the key epochs a hub can open runs at, and so the rows a node keeps
// for one account.
const EpochWindow uint64 = 16

// MaxSpentEpochProofs bounds the proofs of a spent key epoch one change frame
// lists. A hub attaches at most one per holder of the vault version the
// manifest names, so the bound is the core's bound on the participants of a
// version; a test holds the two equal.
const MaxSpentEpochProofs = 5

// SpentEpochReach is how far above the floor one holder's proof of a spent
// key epoch raises it. It bounds what a single dishonest holder's word can
// cost the account: the key epochs one acceptance skips are at most this
// many, and the acceptance count bounds the acceptances within its window, so
// the account keeps room for every change after it.
const SpentEpochReach uint64 = 1 << 32

// MaxManifestCanonicalBytes bounds the canonical bytes of an account manifest
// a hub sends, before they are decoded.
const MaxManifestCanonicalBytes = 2048

// SpentEpoch is one valid proof of a spent key epoch as the floor rule reads
// it: a holder of the version the manifest names signed an acceptance of the
// account at KeyEpoch, so that key epoch is spent for every holder.
type SpentEpoch struct {
	Signer   ids.SignerID
	KeyEpoch uint64
}

// StorableEpoch reports whether a key epoch fits the int64 columns every key
// epoch is stored in. A key epoch past them names nothing the node can hold,
// so a frame that names one is judged on that before any read.
func StorableEpoch(keyEpoch uint64) bool {
	return keyEpoch <= math.MaxInt64
}

// Window returns the floor a change's key epoch must lie above and the
// ceiling, the greatest key epoch it may name, in that order. The floor is
// the greater of the base's key epoch and the greatest key epoch the node
// signed an acceptance of the account at, raised by the valid proofs of spent
// key epochs (RaisedFloor) under the access rule of the version the manifest
// names. A proof of the node's own acceptance is a proof like any other. The
// ceiling is EpochWindow above the floor, and never above the greatest
// storable key epoch: a floor at or past it leaves no key epoch to admit.
//
//nolint:revive // confusing-results: the two bounds of one window, floor first, and named results are refused.
func Window(
	baseKeyEpoch uint64, greatestAccepted *uint64, proofs map[ids.SignerID]uint64, rule accessrule.Rule,
) (uint64, uint64) {
	floor := baseKeyEpoch
	if greatestAccepted != nil && *greatestAccepted > floor {
		floor = *greatestAccepted
	}

	spent := make([]SpentEpoch, 0, len(proofs))
	for signer, keyEpoch := range proofs {
		spent = append(spent, SpentEpoch{Signer: signer, KeyEpoch: keyEpoch})
	}

	floor = RaisedFloor(floor, spent, func(signers []ids.SignerID) bool {
		return rule.Authorizes(signerUUIDs(signers))
	})

	if floor >= math.MaxInt64-EpochWindow {
		return floor, math.MaxInt64
	}

	return floor, floor + EpochWindow
}

// RaisedFloor is the floor a change's key epoch must lie above once the proofs
// of spent key epochs are read: the greatest of floor and two rules.
//
// Rule (a), one holder's word: the greatest proof key epoch e with floor < e
// and e-floor <= SpentEpochReach. A single holder may be dishonest, so its
// word raises the floor by at most SpentEpochReach.
//
// Rule (b), an authorised set's word: the greatest proof key epoch e such that
// authorizes holds for the distinct signers of the proofs at or above e. A set
// the access rule authorises holds an honest holder, whose acceptance proves
// its own floor, so the rule needs no bound. The proofs are read by key epoch
// from the greatest down, every proof of one key epoch joins the set before
// it is asked about, and the set only grows as e falls, so the first
// authorised key epoch is the greatest. A signer named twice counts once.
//
// The caller's proofs keep their order, and authorizes is asked only about
// key epochs above the floor rule (a) gives. A nil authorizes authorises no
// set, so rule (b) raises nothing. Nothing is read or stored.
func RaisedFloor(floor uint64, proofs []SpentEpoch, authorizes func(signers []ids.SignerID) bool) uint64 {
	raised := oneHolderFloor(floor, proofs)

	if keyEpoch, authorised := authorisedEpoch(raised, proofs, authorizes); authorised {
		return keyEpoch
	}

	return raised
}

// oneHolderFloor is rule (a) of RaisedFloor: the greatest proof key epoch
// within SpentEpochReach above floor, or floor when none is.
func oneHolderFloor(floor uint64, proofs []SpentEpoch) uint64 {
	raised := floor

	for _, proof := range proofs {
		if proof.KeyEpoch > raised && proof.KeyEpoch-floor <= SpentEpochReach {
			raised = proof.KeyEpoch
		}
	}

	return raised
}

// authorisedEpoch is rule (b) of RaisedFloor: the greatest proof key epoch
// above the given one at or above which the proofs' distinct signers form a
// set authorizes holds for, and whether there is one. A proof at or below the
// given key epoch raises nothing, so the search stops there.
func authorisedEpoch(
	above uint64, proofs []SpentEpoch, authorizes func(signers []ids.SignerID) bool,
) (uint64, bool) {
	if authorizes == nil {
		return 0, false
	}

	byEpoch := slices.Clone(proofs)
	slices.SortFunc(byEpoch, func(x, y SpentEpoch) int { return cmp.Compare(y.KeyEpoch, x.KeyEpoch) })

	signers := make([]ids.SignerID, 0, len(byEpoch))

	for i, proof := range byEpoch {
		if proof.KeyEpoch <= above {
			break
		}

		if !slices.Contains(signers, proof.Signer) {
			signers = append(signers, proof.Signer)
		}

		lastOfEpoch := i+1 == len(byEpoch) || byEpoch[i+1].KeyEpoch != proof.KeyEpoch
		if lastOfEpoch && authorizes(signers) {
			return proof.KeyEpoch, true
		}
	}

	return 0, false
}

// signerUUIDs is the signer ids as the core's access rule names them.
func signerUUIDs(signers []ids.SignerID) []accessrule.SignerID {
	listed := make([]accessrule.SignerID, len(signers))
	for i, signer := range signers {
		listed[i] = signer.UUID()
	}

	return listed
}
