package account

import (
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// EpochState is an account key epoch's lifecycle. Quarantined material cannot
// be activated; it does not by itself condemn the account.
//
// ENUM(preparing, material_pending, attested, self_tested, active, retired, failed, quarantined)
//
//go:generate go tool go-enum --values
type EpochState string

// Epoch is one (account, key_epoch) cell: the immutable axis every ceremony,
// material and certificate of that epoch hangs from. There is no separate
// configuration axis any more -- the account manifest names the epoch's key
// epoch and protocol, so the epoch row needs only its own lifecycle beside
// the account it belongs to.
type Epoch struct {
	AccountID     ids.AccountID
	KeyEpoch      int64
	State         EpochState
	FailureCode   null.Null[string]
	FailureDetail null.Null[string]
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// NewEpoch opens the (account, key epoch) cell in preparing. A fresh epoch
// carries no failure: the lifecycle constraint forbids one in preparing.
func NewEpoch(accountID ids.AccountID, keyEpoch int64, now time.Time) (*Epoch, error) {
	if keyEpoch < 0 {
		return nil, werr.Wrapf(ErrInvalidEpoch, "key epoch %d is negative", keyEpoch)
	}

	return &Epoch{
		AccountID:     accountID,
		KeyEpoch:      keyEpoch,
		State:         EpochStatePreparing,
		FailureCode:   null.Null[string]{},
		FailureDetail: null.Null[string]{},
		CreatedAt:     now,
		UpdatedAt:     now,
	}, nil
}

// Clone returns a deep copy, safe to hand to a path that mutates the failure
// fields without exposing the caller's copy to the change.
func (e *Epoch) Clone() *Epoch {
	if e == nil {
		return nil
	}
	result := *e

	return &result
}

// SameImmutableInput reports whether two epoch rows are two readings of one
// epoch rather than a conflicting reuse of the axis: same account, same key
// epoch.
func (e *Epoch) SameImmutableInput(other *Epoch) bool {
	return e != nil && other != nil && e.AccountID == other.AccountID && e.KeyEpoch == other.KeyEpoch
}
