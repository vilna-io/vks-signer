package account

import (
	"cmp"
	"math"
	"slices"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// TransferEpochWindow is how far above the greater of the base's key epoch
// and the node's mark a transfer may name its key epoch. It bounds the epochs
// a hub can open tries for, and so the rows a node keeps for one account.
const TransferEpochWindow uint64 = 16

// MaxSpentEpochProofs bounds the proofs of a spent key epoch one transfer
// frame lists. A hub attaches at most one per holder of the vault version the
// transfer names, so the bound is the core's bound on the participants of a
// version; a test holds the two equal.
const MaxSpentEpochProofs = 5

// SpentEpochReach is how far above the floor one holder's proof of a spent
// key epoch raises it. It bounds what a single dishonest holder's word can
// cost the account: the epochs one acceptance skips are at most this many,
// and MaxAcceptancesPerCount bounds the acceptances within a count's life,
// so the account keeps room for every transfer after it.
const SpentEpochReach uint64 = 1 << 32

// SpentEpoch is one valid proof of a spent key epoch as the floor rule reads
// it: a holder of the transfer's target version signed an acceptance of the
// account at KeyEpoch, so that epoch is spent for every holder.
type SpentEpoch struct {
	Signer   ids.SignerID
	KeyEpoch uint64
}

// MaxManifestCanonicalBytes bounds the canonical bytes of an account manifest
// a hub sends, before they are decoded.
const MaxManifestCanonicalBytes = 2048

// MaxActivationChallengeCanonicalBytes bounds the canonical bytes of an
// activation challenge a hub sends, before they are decoded. The largest
// challenge the core validates, with a 65-byte public key, is well within it.
const MaxActivationChallengeCanonicalBytes = 1024

// MarkOf is the node's mark of an account: the key epoch of its stored
// acceptance, and absent when it accepted none.
func MarkOf(stored *Acceptance) null.Null[uint64] {
	if stored == nil {
		return null.Null[uint64]{}
	}

	return null.From(stored.KeyEpoch)
}

// StorableEpoch reports whether a key epoch fits the int64 columns every key
// epoch is stored in. An epoch past them names nothing the node can hold, so
// a frame that names one is judged on that before any read.
func StorableEpoch(keyEpoch uint64) bool {
	return keyEpoch <= math.MaxInt64
}

// RaisedFloor is the floor a transfer's key epoch must lie above once the
// proofs of spent epochs are read: the greatest of floor and two rules.
//
// Rule (a), one holder's word: the greatest proof epoch e with floor < e and
// e-floor <= SpentEpochReach. A single holder may be dishonest, so its word
// raises the floor by at most SpentEpochReach.
//
// Rule (b), an authorised set's word: the greatest proof epoch e such that
// authorizes holds for the distinct signers of the proofs at or above e. A set
// the access rule authorises holds an honest holder, whose acceptance proves
// its own mark, so the rule needs no bound. The proofs are read by key epoch
// from the greatest down, every proof of one epoch joins the set before it is
// asked about, and the set only grows as e falls, so the first authorised
// epoch is the greatest. A signer named twice counts once.
//
// The caller's proofs keep their order, and authorizes is asked only about
// epochs above the floor rule (a) gives. A nil authorizes authorises no set,
// so rule (b) raises nothing. Nothing is read or stored.
func RaisedFloor(floor uint64, proofs []SpentEpoch, authorizes func(signers []ids.SignerID) bool) uint64 {
	raised := oneHolderFloor(floor, proofs)

	if epoch, authorised := authorisedEpoch(raised, proofs, authorizes); authorised {
		return epoch
	}

	return raised
}

// oneHolderFloor is rule (a) of RaisedFloor: the greatest proof epoch within
// SpentEpochReach above floor, or floor when none is.
func oneHolderFloor(floor uint64, proofs []SpentEpoch) uint64 {
	raised := floor

	for _, proof := range proofs {
		if proof.KeyEpoch > raised && proof.KeyEpoch-floor <= SpentEpochReach {
			raised = proof.KeyEpoch
		}
	}

	return raised
}

// authorisedEpoch is rule (b) of RaisedFloor: the greatest proof epoch above
// the given epoch at or above which the proofs' distinct signers form a set
// authorizes holds for, and whether there is one. A proof at or below the
// given epoch raises nothing, so the search stops there.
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

// CheckTransferEpoch judges the key epoch a transfer names against the floor:
// the greater of the base's key epoch and the node's mark, raised by the
// proofs of spent epochs (RaisedFloor). The epoch lies above the raised floor,
// at most TransferEpochWindow above it, and can be stored as an int64. An
// epoch at or below the floor would name a key the account already moved
// past; one far above it would let a hub open tries without bound. A refusal
// wraps ErrTransferEpochRefused.
func CheckTransferEpoch(
	keyEpoch, baseEpoch uint64, mark null.Null[uint64], proofs []SpentEpoch,
	authorizes func(signers []ids.SignerID) bool,
) error {
	floor := baseEpoch
	if mark.Valid && mark.Val > floor {
		floor = mark.Val
	}

	if !StorableEpoch(keyEpoch) {
		return werr.Wrapf(ErrTransferEpochRefused, "key epoch %d cannot be stored", keyEpoch)
	}

	raised := RaisedFloor(floor, proofs, authorizes)

	if keyEpoch <= raised {
		return werr.Wrapf(ErrTransferEpochRefused,
			"key epoch %d is not above the floor %d of the base, the mark and the spent epochs", keyEpoch, raised)
	}

	if keyEpoch-raised > TransferEpochWindow {
		return werr.Wrapf(ErrTransferEpochRefused,
			"key epoch %d is more than %d above the floor %d of the base, the mark and the spent epochs",
			keyEpoch, TransferEpochWindow, raised)
	}

	return nil
}
