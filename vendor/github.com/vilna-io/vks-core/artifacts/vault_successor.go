package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/identity"
)

// Time limits of a replacement version.
const (
	// RevisionMaxWindowMs is the longest acceptance window a replacement
	// version may declare: ExpiresAtUnixMs - CreatedAtUnixMs, 30 days.
	RevisionMaxWindowMs int64 = 30 * 24 * 60 * 60 * 1000
	// RevisionMaxFutureSkewMs is how far in the future of the caller's clock
	// a replacement version's CreatedAtUnixMs may lie, 5 minutes. This
	// package reads no clock; the caller applies it.
	RevisionMaxFutureSkewMs int64 = 5 * 60 * 1000
)

// SuccessorRule names the condition a proposed vault version failed in
// CheckSuccessor. The values are stable strings a caller may record or
// report.
type SuccessorRule string

const (
	// SuccessorManifestInvalid: the current or the proposed manifest fails
	// Validate.
	SuccessorManifestInvalid SuccessorRule = "manifest_invalid"
	// SuccessorNotNext: the proposed manifest is not the next version of the
	// current one. It must be layout 2, a replacement, of the same vault,
	// exactly one sequence deeper, and name the current manifest's hash as
	// its predecessor.
	SuccessorNotNext SuccessorRule = "not_next"
	// SuccessorShapeChanged: the vault's shape differs. Both versions must
	// have the same number of participants, the same set of seats and the
	// same access rule expressed by seats (SeatRule), so a holder change
	// never moves a seat between required and optional or changes the
	// threshold.
	SuccessorShapeChanged SuccessorRule = "shape_changed"
	// SuccessorHolderNotFresh: a seat's proposed holder is neither the
	// current holder of that seat, unchanged in signer id and both key
	// fingerprints, nor a newcomer. A newcomer's signer id is no current
	// participant's, and neither of its fingerprints equals any fingerprint,
	// of either kind, of any current participant. This refuses a current
	// participant taking a second seat or another participant's seat.
	SuccessorHolderNotFresh SuccessorRule = "holder_not_fresh"
	// SuccessorQuorumLost: too much changes at once. The holders kept from
	// the current version must on their own satisfy the access rule, and
	// fewer seats may change holder than the smallest signing set has
	// members.
	SuccessorQuorumLost SuccessorRule = "quorum_lost"
	// SuccessorNoChange: no seat changes holder.
	SuccessorNoChange SuccessorRule = "no_change"
	// SuccessorWindowTooLong: the proposed acceptance window,
	// ExpiresAtUnixMs - CreatedAtUnixMs, is longer than RevisionMaxWindowMs.
	SuccessorWindowTooLong SuccessorRule = "window_too_long"
)

// SuccessorError is the refusal of CheckSuccessor: the condition the
// proposed version failed and a human-readable detail. It is in the
// ErrInvalid class. When a manifest fails Validate, the error Validate
// returned stays in the chain as well, so a manifest of a layout this
// package does not know is also ErrUnsupported.
type SuccessorError struct {
	Rule   SuccessorRule
	Detail string
	// cause is the error that made the rule fail, if any.
	cause error
}

// Error returns the class, the rule and the detail.
func (e *SuccessorError) Error() string {
	return fmt.Sprintf("%s: vault version successor %s: %s", ErrInvalid, e.Rule, e.Detail)
}

// Unwrap returns ErrInvalid and, when there is one, the cause.
func (e *SuccessorError) Unwrap() []error {
	if e.cause == nil {
		return []error{ErrInvalid}
	}

	return []error{ErrInvalid, e.cause}
}

func successorError(rule SuccessorRule, format string, args ...any) *SuccessorError {
	return &SuccessorError{Rule: rule, Detail: fmt.Sprintf(format, args...), cause: nil}
}

// CheckSuccessor reports whether proposed may follow current, as far as the
// two manifests alone decide. It reads no clock and no stored state. It
// returns nil or a *SuccessorError naming the first condition, in the order
// of the SuccessorRule constants, that proposed fails: both manifests are
// valid; proposed is the next version of current; the vault keeps its shape;
// every seat's holder is either unchanged or a newcomer unknown to current;
// the kept holders keep a quorum and fewer seats change than the smallest
// signing set has members; at least one seat changes; and the acceptance
// window is at most RevisionMaxWindowMs.
//
// current may be a layout-1 manifest, whose seats are derived from its
// signer ids; its successor keeps those seats.
//
// What the two manifests cannot decide stays with the caller:
//
//   - current is the caller's own current, final version of the vault;
//   - no newcomer's signer id or fingerprint appears in any version of the
//     vault the caller has ever seen, not only in current. The one exception
//     is a holder proposed again for the same seat after a sibling proposal
//     that did not complete;
//   - the caller keeps its own seat, and if the caller is a newcomer, it is
//     named exactly once, with its own signer id and fingerprints;
//   - proposed.CreatedAtUnixMs is at most RevisionMaxFutureSkewMs ahead of
//     the caller's clock, and the window has not expired;
//   - any conflict the caller has recorded for the vault, and whether the
//     caller's share was restored from a backup;
//   - at most one acceptance is live for each previous version.
func CheckSuccessor(current, proposed VaultManifest) error {
	checks := []func(current, proposed VaultManifest) *SuccessorError{
		checkSuccessorValid,
		checkSuccessorIsNext,
		checkSuccessorShape,
		checkSuccessorHolders,
		checkSuccessorQuorum,
		checkSuccessorChanges,
		checkSuccessorWindow,
	}

	for _, check := range checks {
		err := check(current, proposed)
		if err != nil {
			return err
		}
	}

	return nil
}

func checkSuccessorValid(current, proposed VaultManifest) *SuccessorError {
	err := current.Validate()
	if err != nil {
		refusal := successorError(SuccessorManifestInvalid, "current version: %v", err)
		refusal.cause = err

		return refusal
	}

	err = proposed.Validate()
	if err != nil {
		refusal := successorError(SuccessorManifestInvalid, "proposed version: %v", err)
		refusal.cause = err

		return refusal
	}

	return nil
}

func checkSuccessorIsNext(current, proposed VaultManifest) *SuccessorError {
	switch {
	case proposed.Version != VaultManifestVersion2:
		return successorError(SuccessorNotNext, "proposed version has layout %d, want %d",
			proposed.Version, VaultManifestVersion2)
	case proposed.Change != ChangeReplacement:
		return successorError(SuccessorNotNext, "proposed version is %q, want %q",
			proposed.Change, ChangeReplacement)
	case proposed.VaultID != current.VaultID:
		return successorError(SuccessorNotNext, "proposed version is of vault %s, want %s",
			proposed.VaultID, current.VaultID)
	case proposed.Sequence != current.Sequence+1:
		return successorError(SuccessorNotNext, "proposed version has sequence %d, want %d",
			proposed.Sequence, current.Sequence+1)
	case proposed.PreviousVaultHash != current.Hash():
		return successorError(SuccessorNotNext, "proposed version does not name the current version's hash")
	}

	return nil
}

func checkSuccessorShape(current, proposed VaultManifest) *SuccessorError {
	if len(proposed.Participants) != len(current.Participants) {
		return successorError(SuccessorShapeChanged, "proposed version has %d participants, current has %d",
			len(proposed.Participants), len(current.Participants))
	}

	// Both manifests are valid, so seats are distinct in each; with equal
	// counts, every current seat present in proposed means equal seat sets.
	for _, participant := range current.Participants {
		seat, _ := current.SeatOf(participant.SignerID)
		if _, ok := proposed.HolderOf(seat); !ok {
			return successorError(SuccessorShapeChanged, "proposed version has no seat %q", seat)
		}
	}

	currentRule, err := current.SeatRule()
	if err != nil {
		return successorError(SuccessorManifestInvalid, "current version: %v", err)
	}

	proposedRule, err := proposed.SeatRule()
	if err != nil {
		return successorError(SuccessorManifestInvalid, "proposed version: %v", err)
	}

	if !currentRule.Equal(proposedRule) {
		return successorError(SuccessorShapeChanged, "the access rule expressed by seats differs")
	}

	return nil
}

func checkSuccessorHolders(current, proposed VaultManifest) *SuccessorError {
	knownIDs := make(map[uuid.UUID]struct{}, len(current.Participants))
	knownKeys := make(map[identity.Fingerprint]struct{})

	for _, participant := range current.Participants {
		knownIDs[participant.SignerID] = struct{}{}
		knownKeys[participant.IdentityKeyFingerprint] = struct{}{}
		knownKeys[participant.EncryptionKeyFingerprint] = struct{}{}
	}

	for _, held := range seatHolders(current, proposed) {
		if sameHolder(held.current, held.proposed) {
			continue
		}

		err := checkNewcomer(held, knownIDs, knownKeys)
		if err != nil {
			return err
		}
	}

	return nil
}

// checkNewcomer refuses a seat's new holder whose signer id, or either of
// whose key fingerprints, belongs to a participant of the current version.
// knownKeys holds both fingerprint kinds together, so a fingerprint reused
// as the other kind is refused as well.
func checkNewcomer(
	held seatHolding, knownIDs map[uuid.UUID]struct{}, knownKeys map[identity.Fingerprint]struct{},
) *SuccessorError {
	newcomer := held.proposed
	if _, known := knownIDs[newcomer.SignerID]; known {
		return successorError(SuccessorHolderNotFresh,
			"seat %q: signer %s is a participant of the current version", held.seat, newcomer.SignerID)
	}

	for _, fingerprint := range []identity.Fingerprint{
		newcomer.IdentityKeyFingerprint, newcomer.EncryptionKeyFingerprint,
	} {
		if _, known := knownKeys[fingerprint]; known {
			return successorError(SuccessorHolderNotFresh,
				"seat %q: key fingerprint %q belongs to a participant of the current version",
				held.seat, fingerprint)
		}
	}

	return nil
}

func checkSuccessorQuorum(current, proposed VaultManifest) *SuccessorError {
	kept, changed := keptAndChanged(current, proposed)

	if !proposed.AccessRule.Authorizes(kept) {
		return successorError(SuccessorQuorumLost, "the %d kept holders do not satisfy the access rule", len(kept))
	}

	if smallest := proposed.AccessRule.MinSigningSetSize(); changed >= smallest {
		return successorError(SuccessorQuorumLost,
			"%d seats change holder; fewer than the smallest signing set of %d may", changed, smallest)
	}

	return nil
}

func checkSuccessorChanges(current, proposed VaultManifest) *SuccessorError {
	if _, changed := keptAndChanged(current, proposed); changed == 0 {
		return successorError(SuccessorNoChange, "no seat changes holder")
	}

	return nil
}

func checkSuccessorWindow(_, proposed VaultManifest) *SuccessorError {
	// Validate guarantees ExpiresAtUnixMs > CreatedAtUnixMs. A difference
	// too large for an int64 wraps to a negative value, which is refused
	// like any other window longer than the limit.
	window := proposed.ExpiresAtUnixMs - proposed.CreatedAtUnixMs
	if window <= 0 || window > RevisionMaxWindowMs {
		return successorError(SuccessorWindowTooLong,
			"the acceptance window from %d to %d is longer than %d ms",
			proposed.CreatedAtUnixMs, proposed.ExpiresAtUnixMs, RevisionMaxWindowMs)
	}

	return nil
}

// seatHolding is one seat with its holder in the current and the proposed
// version.
type seatHolding struct {
	seat     string
	current  Participant
	proposed Participant
}

// seatHolders pairs every seat of current with its holders in both versions.
// It is called only after the shape check, so every seat has a proposed
// holder.
func seatHolders(current, proposed VaultManifest) []seatHolding {
	out := make([]seatHolding, 0, len(current.Participants))

	for _, participant := range current.Participants {
		seat, _ := current.SeatOf(participant.SignerID)
		holder, _ := proposed.HolderOf(seat)
		out = append(out, seatHolding{seat: seat, current: participant, proposed: holder})
	}

	return out
}

// keptAndChanged returns the signer ids of the seats whose holder is
// unchanged and the number of seats whose holder changes.
func keptAndChanged(current, proposed VaultManifest) ([]uuid.UUID, int) {
	kept := make([]uuid.UUID, 0, len(current.Participants))
	changed := 0

	for _, held := range seatHolders(current, proposed) {
		if sameHolder(held.current, held.proposed) {
			kept = append(kept, held.current.SignerID)
		} else {
			changed++
		}
	}

	return kept, changed
}

// sameHolder reports whether two participants are one holder: the same
// signer id and the same two key fingerprints. The seat is not compared;
// a layout-1 participant stores none.
func sameHolder(a, b Participant) bool {
	return a.SignerID == b.SignerID &&
		a.IdentityKeyFingerprint == b.IdentityKeyFingerprint &&
		a.EncryptionKeyFingerprint == b.EncryptionKeyFingerprint
}
