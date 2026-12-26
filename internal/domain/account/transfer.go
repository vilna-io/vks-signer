package account

import (
	"math"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// TransferEpochWindow is how far above the greater of the base's key epoch
// and the node's mark a transfer may name its key epoch. It bounds the epochs
// a hub can open tries for, and so the rows a node keeps for one account.
const TransferEpochWindow uint64 = 16

// MaxManifestCanonicalBytes bounds the canonical bytes of an account manifest
// a hub sends, before they are decoded.
const MaxManifestCanonicalBytes = 2048

// MaxActivationChallengeCanonicalBytes bounds the canonical bytes of an
// activation challenge a hub sends, before they are decoded. The largest
// challenge the core validates, with a 65-byte public key, is well within it.
const MaxActivationChallengeCanonicalBytes = 1024

// MarkOf is the node's mark of an account: the greatest key epoch among the
// epochs of the certificates it accepted, and absent when it accepted none.
// The epochs come from columns that hold a stored key epoch, so a negative
// one is a defect of the storage and is refused rather than read as a mark.
func MarkOf(acceptedEpochs []int64) (null.Null[uint64], error) {
	var mark null.Null[uint64]

	for _, epoch := range acceptedEpochs {
		if epoch < 0 {
			return null.Null[uint64]{}, werr.Wrapf(errorz.StorageFailure,
				"an accepted certificate is stored under the negative key epoch %d", epoch)
		}

		if !mark.Valid || uint64(epoch) > mark.Val {
			mark = null.From(uint64(epoch))
		}
	}

	return mark, nil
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
