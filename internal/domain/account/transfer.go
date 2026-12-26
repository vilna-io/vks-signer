package account

import (
	"math"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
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

// CheckTransferEpoch judges the key epoch a transfer names against the base it
// starts from and the node's mark: it lies above both, at most
// TransferEpochWindow above the greater of them, and can be stored as an
// int64. An epoch at or below either would name a key the node already moved
// past; one far above them would let a hub open tries without bound. A
// refusal wraps ErrTransferEpochRefused.
func CheckTransferEpoch(keyEpoch, baseEpoch uint64, mark null.Null[uint64]) error {
	floor := baseEpoch
	if mark.Valid && mark.Val > floor {
		floor = mark.Val
	}

	if !StorableEpoch(keyEpoch) {
		return werr.Wrapf(ErrTransferEpochRefused, "key epoch %d cannot be stored", keyEpoch)
	}

	if keyEpoch <= floor {
		return werr.Wrapf(ErrTransferEpochRefused,
			"key epoch %d is not above the base's epoch %d and the node's mark", keyEpoch, baseEpoch)
	}

	if keyEpoch-floor > TransferEpochWindow {
		return werr.Wrapf(ErrTransferEpochRefused,
			"key epoch %d is more than %d above the base's epoch %d and the node's mark",
			keyEpoch, TransferEpochWindow, baseEpoch)
	}

	return nil
}
