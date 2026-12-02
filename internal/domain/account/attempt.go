package account

import (
	"bytes"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// AttemptKind names the ceremony an attempt runs. The values are lowercase,
// like every enum in the new canon, and they match ceremony_attempts_kind_check
// in the baseline migration.
//
//go:generate go tool go-enum --values --template ../../../configs/go-enum-header.tmpl
type AttemptKind string

const (
	AttemptKindDKG        AttemptKind = "dkg"
	AttemptKindActivation AttemptKind = "activation"
	AttemptKindSigning    AttemptKind = "signing"
)

// AttemptKinds lists every declared AttemptKind; enum_check_test.go's
// TestEnumCheckConstraints consumes it to pin ceremony_attempts_kind_check in
// both directions.
func AttemptKinds() []AttemptKind {
	return []AttemptKind{AttemptKindDKG, AttemptKindActivation, AttemptKindSigning}
}

// AttemptState is an attempt's lifecycle. The values are lowercase and match
// ceremony_attempts_state_check in the baseline migration.
//
// ENUM(pending, running, succeeded, failed, expired, native_state_lost)
type AttemptState string

// Attempt is one Hub-minted ceremony attempt this signer adopted, on the
// (account, key epoch) axis the attempt runs over. The Hub mints the
// identifier and this signer adopts it: one id on
// the wire, in this row, and in the attestation the attempt produces.
type Attempt struct {
	AttemptID     ids.AttemptID
	AccountID     ids.AccountID
	KeyEpoch      int64
	Kind          AttemptKind
	State         AttemptState
	RequestBytes  []byte
	RequestHash   string
	ResponseBytes []byte
	ResponseHash  *string
	ErrorCode     *string
	ErrorDetail   *string
	ExpiresAt     time.Time
	StartedAt     *time.Time
	EndedAt       *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Clone returns a deep copy, safe to hand to a path that mutates the outcome
// fields without exposing the caller's copy to the change.
func (a *Attempt) Clone() *Attempt {
	if a == nil {
		return nil
	}
	result := *a
	result.RequestBytes = bytes.Clone(a.RequestBytes)
	result.ResponseBytes = bytes.Clone(a.ResponseBytes)
	result.ResponseHash = clonePtr(a.ResponseHash)
	result.ErrorCode = clonePtr(a.ErrorCode)
	result.ErrorDetail = clonePtr(a.ErrorDetail)
	result.StartedAt = clonePtr(a.StartedAt)
	result.EndedAt = clonePtr(a.EndedAt)

	return &result
}

// SameImmutableInput reports whether two attempt rows are two readings of one
// adopted attempt rather than a conflicting reuse of its identifier: the
// identifier, the account and key epoch axes, the kind, the exact request,
// its hash, and the deadline as it was adopted. The deadline belongs here and
// not in SameAdoption because the two predicates answer different questions:
// this one asks whether the stored row may be replaced by what arrived (the
// persistence conflict test), while SameAdoption asks whether an announcement
// names the attempt this signer already works -- and a Hub restamping a
// deadline as an attempt makes progress is an ordinary re-announcement, not a
// contradiction.
func (a *Attempt) SameImmutableInput(other *Attempt) bool {
	if a == nil || other == nil {
		return false
	}

	key := attemptImmutableKey{
		AttemptID:          a.AttemptID,
		AccountID:          a.AccountID,
		KeyEpoch:           a.KeyEpoch,
		Kind:               a.Kind,
		RequestHash:        a.RequestHash,
		ExpiresAtUnixMicro: a.ExpiresAt.UnixMicro(),
	}
	otherKey := attemptImmutableKey{
		AttemptID:          other.AttemptID,
		AccountID:          other.AccountID,
		KeyEpoch:           other.KeyEpoch,
		Kind:               other.Kind,
		RequestHash:        other.RequestHash,
		ExpiresAtUnixMicro: other.ExpiresAt.UnixMicro(),
	}

	return key == otherKey && bytes.Equal(a.RequestBytes, other.RequestBytes)
}

type attemptImmutableKey struct {
	AttemptID          ids.AttemptID
	AccountID          ids.AccountID
	KeyEpoch           int64
	Kind               AttemptKind
	RequestHash        string
	ExpiresAtUnixMicro int64
}
