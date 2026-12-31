package account

import (
	"bytes"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// MaxActivationChallengeCanonicalBytes bounds the canonical bytes of an
// activation challenge a hub sends, before they are decoded. The largest
// challenge the core validates, with a 65-byte public key, is well within it.
const MaxActivationChallengeCanonicalBytes = 1024

// AttemptKind names the ceremony an attempt runs. The values are lowercase,
// like every enum in the new canon, and they match ceremony_attempts_kind_check
// in the baseline migration. A change of access runs as change; its
// self-tests are activation attempts at the change's key epoch.
//
// ENUM(DKG=dkg, activation, signing, change)
//
//go:generate go tool go-enum --values
type AttemptKind string

// AttemptState is an attempt's lifecycle. The values are lowercase and match
// ceremony_attempts_state_check in the baseline migration.
//
// ENUM(pending, running, succeeded, failed, expired, native_state_lost)
type AttemptState string

// AttemptFailure is why an attempt ended without a result, in this node's own
// words: the only spellings an attempt row records as its error code.
//
//   - replaced: another run takes this run's place: the hub declared the
//     session over (a ceremony abort), or a new run of the account was
//     admitted in its stead.
//   - superseded: the account moved on without this run: it was closed, it
//     switched to another state, or the base the run started from is no
//     longer its latest.
//   - version_left: the node left the vault version the attempt ran under for
//     a later final one.
//   - public_key_mismatch: a key the run produced or read disagrees with the
//     one it must equal.
//   - roster_untrusted: the signer bundles the hub resolved do not match the
//     vault version the attempt runs under.
//   - library_failed: the work is one this node can never do: the suite,
//     manifest, material, access rule or intent is unusable.
//   - deadline_passed: the attempt's deadline passed before it finished.
//   - native_state_lost: the run's live native state is gone and no process
//     can resume it.
//
// ENUM(replaced, superseded, version_left, public_key_mismatch, roster_untrusted, library_failed, deadline_passed, native_state_lost)
type AttemptFailure string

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
	ResponseHash  null.Null[string]
	ErrorCode     null.Null[string]
	ErrorDetail   null.Null[string]
	ExpiresAt     time.Time
	StartedAt     null.Null[time.Time]
	EndedAt       null.Null[time.Time]
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// AttemptParams is what a ceremony attempt is adopted from: the identifier the
// Hub minted and the immutable input it runs over.
type AttemptParams struct {
	AttemptID    ids.AttemptID
	AccountID    ids.AccountID
	KeyEpoch     int64
	Kind         AttemptKind
	RequestBytes []byte
	RequestHash  string
	ExpiresAt    time.Time
}

// NewAttempt adopts one ceremony attempt as a pending row. A pending attempt
// carries no outcome, no error and no instant of its own: it was created now
// and has neither started nor ended. The input is held to what the
// ceremony_attempts table already enforces (a declared kind, a non-negative
// epoch, request bytes, a request digest), so an attempt that could never be
// stored is refused here and not at the insert.
func NewAttempt(params AttemptParams, now time.Time) (*Attempt, error) {
	switch {
	case !params.Kind.IsValid():
		return nil, werr.Wrapf(ErrInvalidAttempt, "kind %q is not a ceremony kind", params.Kind)
	case params.KeyEpoch < 0:
		return nil, werr.Wrapf(ErrInvalidAttempt, "key epoch %d is negative", params.KeyEpoch)
	case len(params.RequestBytes) == 0:
		return nil, werr.Wrapf(ErrInvalidAttempt, "the request carries no bytes")
	case !wellFormedHash(params.RequestHash):
		return nil, werr.Wrapf(ErrInvalidAttempt, "the request digest is not a prefixed sha256 digest")
	}

	return &Attempt{
		AttemptID:     params.AttemptID,
		AccountID:     params.AccountID,
		KeyEpoch:      params.KeyEpoch,
		Kind:          params.Kind,
		State:         AttemptStatePending,
		RequestBytes:  params.RequestBytes,
		RequestHash:   params.RequestHash,
		ResponseBytes: nil,
		ResponseHash:  null.Null[string]{},
		ErrorCode:     null.Null[string]{},
		ErrorDetail:   null.Null[string]{},
		ExpiresAt:     params.ExpiresAt,
		StartedAt:     null.Null[time.Time]{},
		EndedAt:       null.Null[time.Time]{},
		CreatedAt:     now,
		UpdatedAt:     now,
	}, nil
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
