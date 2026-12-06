package account

import (
	"bytes"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// The Hub mints every AttemptID and this signer adopts it: one identifier on
// the wire, in this row, and in the attestation the attempt produces.
// The two questions that identifier raises —
// "have I already adopted this one?" and "is this attempt still live?" — are
// answered here rather than at each call site, because both are asked from the
// ceremony path and from the transaction path and the answers must not drift.

// SameAdoption reports whether an attempt already on disk is the same adopted
// attempt as candidate.
//
// It deliberately EXCLUDES the deadline, and the exclusion is the same safety
// property control identity has: the Hub restamps a deadline as an attempt
// makes progress, so comparing it would turn the Hub's ordinary
// re-announcement of an attempt this signer is still working into a
// contradiction — answered, under the rule for conflicting bytes, by killing
// the Hub's own live attempt. What is compared is what decides WHICH attempt
// this is: the identifier, the account and key epoch axes, the kind, and the
// exact request the attempt is over.
func (a *Attempt) SameAdoption(other *Attempt) bool {
	if a == nil || other == nil {
		return false
	}

	key := adoptionKey{
		AttemptID: a.AttemptID, AccountID: a.AccountID,
		KeyEpoch: a.KeyEpoch, Kind: a.Kind, RequestHash: a.RequestHash,
	}
	otherKey := adoptionKey{
		AttemptID: other.AttemptID, AccountID: other.AccountID,
		KeyEpoch: other.KeyEpoch, Kind: other.Kind, RequestHash: other.RequestHash,
	}

	return key == otherKey && bytes.Equal(a.RequestBytes, other.RequestBytes)
}

type adoptionKey struct {
	AttemptID   ids.AttemptID
	AccountID   ids.AccountID
	KeyEpoch    int64
	Kind        AttemptKind
	RequestHash string
}

// Terminal reports whether an attempt in this state can never run again.
// Attempts are monotonic-terminal: a terminal one
// is answered from what it recorded, never restarted under the same id.
func (s AttemptState) Terminal() bool {
	// Written as "not live" rather than "one of the four terminal states"
	// because the safe answer for a value this package does not declare is
	// terminal: refusing to run native work under a row nobody can read is
	// what a fail-closed default means here.
	//nolint:exhaustive // the default arm IS the answer for every terminal state and for any value outside the set.
	switch s {
	case AttemptStatePending, AttemptStateRunning:
		return false
	default:
		return true
	}
}

// Terminal reasons a replacement attempt may follow, spelled the way the
// attempt row records them and the relay contract names them. Not every
// reason declared here is remintable; Remintable below names which ones are.
const (
	ReasonNativeStateLost = "native_state_lost"
	ReasonAttemptExpired  = "attempt_expired"
	ReasonAccountClosed   = "account_closed"
	// ReasonHubAborted records this signer's own end of an attempt the Hub
	// declared over with a CeremonyAbort frame, which carries no reason of
	// its own (the Hub states the fact; the reason committed to the row is
	// this signer's). It is remintable: the Hub aborts an attempt exactly so
	// it can replace it, and a non-remintable local reason here would make
	// this signer refuse the very replacement the Hub had every right to
	// mint.
	ReasonHubAborted = "hub_aborted"
)

// EffectiveDeadline returns min(max(stored, announced), parent).
//
// Announcements may extend an attempt, but never beyond its immutable parent
// window. This rule is shared by active execution and sibling-expiry checks.
// An announcement without a parent window returns ErrUncappedDeadline rather
// than allowing an uncapped extension. With no announcement, pass zero for both
// announcedUnixMs and the parent window.
func (a *Attempt) EffectiveDeadline(announcedUnixMs int64, parent time.Time) (time.Time, error) {
	if announcedUnixMs > 0 && parent.IsZero() {
		return time.Time{}, ErrUncappedDeadline
	}

	deadline := a.ExpiresAt

	if announcedUnixMs > 0 {
		announced := time.UnixMilli(announcedUnixMs).UTC()
		if announced.After(deadline) {
			deadline = announced
		}
	}

	if !parent.IsZero() && deadline.After(parent) {
		deadline = parent
	}

	return deadline, nil
}

// Remintable permits replacement after native-state loss, expiration, or a Hub
// abort. The parent must still be valid; callers enforce its validity.
// Live attempts cannot be replaced: distinct attempt IDs could otherwise run
// concurrent signing jobs over one share. Other terminal outcomes stay final.
func (a *Attempt) Remintable() bool {
	if a == nil {
		return false
	}

	if !a.ErrorCode.Valid || !a.State.Terminal() {
		return false
	}

	return a.ErrorCode.Val == ReasonNativeStateLost || a.ErrorCode.Val == ReasonAttemptExpired ||
		a.ErrorCode.Val == ReasonHubAborted
}

// Repointable also permits replacement after successful signing participation
// without collected response bytes. This lets peers retry when the designated
// result party loses its native state after their final round.
// A live attempt or a successful attempt with a stored result remains protected.
// The caller separately ensures that the transaction is not already signed.
func (a *Attempt) Repointable() bool {
	if a == nil {
		return false
	}

	if a.Remintable() {
		return true
	}

	return a.Kind == AttemptKindSigning &&
		a.State == AttemptStateSucceeded &&
		len(a.ResponseBytes) == 0
}
