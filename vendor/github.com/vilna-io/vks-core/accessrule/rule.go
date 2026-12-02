// Package accessrule validates ALL(required) AND K_OF(optional) access rules
// and enumerates their minimal quorums. It performs no I/O; the cryptographic
// backend must enforce the resulting access structure.
package accessrule

import (
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// Validation errors distinguish invalid rules from malformed encodings.
var (
	// ErrRuleInvalid is every refusal of Validate and MinimalQuorums: the
	// participant count, uniqueness, overlap, threshold bounds, an empty
	// authorized quorum, a participant the rule does not cover, and a
	// quorum count above the maximum.
	ErrRuleInvalid = errors.New("access rule is invalid")

	// ErrMalformed is every refusal of Decode: a truncated field, a signer
	// id that is not sixteen bytes, a threshold too large for an int,
	// trailing bytes, an encoding version nobody speaks.
	ErrMalformed = errors.New("access rule encoding is malformed")
)

// SignerID identifies a signer node within a vault's manifest.
type SignerID = uuid.UUID

// Rule requires every Required signer and at least Threshold Optional signers.
type Rule struct {
	Required  []SignerID
	Optional  []SignerID
	Threshold int
}

// Quorum is one authorized set of signer IDs.
type Quorum []SignerID

const (
	// MinParticipants is the smallest participant set a Rule may cover.
	MinParticipants = 2
	// MaxParticipants is the largest participant set a Rule may cover.
	MaxParticipants = 5
	// MaxQuorums independently bounds enumeration if MaxParticipants increases.
	// With five participants, the largest valid combination count is C(5,2)=10.
	MaxQuorums = 16
)

// Validate checks the rule against the manifest's participant set:
// participant count, uniqueness, no overlap between Required and Optional,
// threshold bounds, a non-empty authorized quorum, full coverage of
// participants by the rule, and a minimal-quorum count within MaxQuorums.
// Every rejection wraps ErrRuleInvalid naming the rule it violated.
func (r Rule) Validate(participants []SignerID) error {
	count := len(participants)
	if count < MinParticipants || count > MaxParticipants {
		return fmt.Errorf(
			"%w: rule covers %d participants, want between %d and %d",
			ErrRuleInvalid,
			count,
			MinParticipants,
			MaxParticipants,
		)
	}

	err := r.validateShape()
	if err != nil {
		return err
	}

	err = r.validateCoverage(participants)
	if err != nil {
		return err
	}

	_, err = r.MinimalQuorums()

	return err
}

// validateShape checks the rule against itself, independent of any
// particular participant set: no duplicate or overlapping signer, threshold
// within range, and a non-empty authorized quorum.
func (r Rule) validateShape() error {
	id, dup := firstDuplicate(r.Required)
	if dup {
		return fmt.Errorf("%w: signer %s is required more than once", ErrRuleInvalid, id)
	}

	id, dup = firstDuplicate(r.Optional)
	if dup {
		return fmt.Errorf("%w: signer %s is optional more than once", ErrRuleInvalid, id)
	}

	id, overlap := firstIn(r.Required, r.Optional)
	if overlap {
		return fmt.Errorf("%w: signer %s is both required and optional", ErrRuleInvalid, id)
	}

	if r.Threshold < 0 || r.Threshold > len(r.Optional) {
		return fmt.Errorf(
			"%w: threshold %d is out of range for %d optional signers", ErrRuleInvalid, r.Threshold, len(r.Optional))
	}

	if len(r.Optional) > 0 && r.Threshold == 0 {
		return fmt.Errorf("%w: rule has optional signers but threshold is zero", ErrRuleInvalid)
	}

	if len(r.Required) == 0 && r.Threshold == 0 {
		return fmt.Errorf("%w: rule authorizes an empty quorum", ErrRuleInvalid)
	}

	return nil
}

// validateCoverage checks the rule against participants: every participant
// must be named by the rule, and the rule must not name a signer outside
// participants.
func (r Rule) validateCoverage(participants []SignerID) error {
	id, uncovered := firstNotIn(participants, r.Required, r.Optional)
	if uncovered {
		return fmt.Errorf("%w: participant %s is not covered by the rule", ErrRuleInvalid, id)
	}

	id, unknown := firstNotAmong(r.Required, r.Optional, participants)
	if unknown {
		return fmt.Errorf("%w: signer %s is not a participant of this manifest", ErrRuleInvalid, id)
	}

	return nil
}

// firstDuplicate reports the first ID in ids that also appears earlier in
// ids, if any.
func firstDuplicate(ids []SignerID) (SignerID, bool) {
	seen := make(map[SignerID]bool, len(ids))

	for _, id := range ids {
		if seen[id] {
			return id, true
		}

		seen[id] = true
	}

	return SignerID{}, false
}

// firstIn reports the first member of a that also appears in b, if any.
func firstIn(a, b []SignerID) (SignerID, bool) {
	inB := make(map[SignerID]bool, len(b))
	for _, id := range b {
		inB[id] = true
	}

	for _, id := range a {
		if inB[id] {
			return id, true
		}
	}

	return SignerID{}, false
}

// firstNotIn reports the first member of ids that is present in neither
// required nor optional, if any.
func firstNotIn(ids, required, optional []SignerID) (SignerID, bool) {
	covered := make(map[SignerID]bool, len(required)+len(optional))
	for _, id := range required {
		covered[id] = true
	}

	for _, id := range optional {
		covered[id] = true
	}

	for _, id := range ids {
		if !covered[id] {
			return id, true
		}
	}

	return SignerID{}, false
}

// firstNotAmong reports the first member of required or optional that is not
// present in known, if any.
func firstNotAmong(required, optional, known []SignerID) (SignerID, bool) {
	present := make(map[SignerID]bool, len(known))
	for _, id := range known {
		present[id] = true
	}

	for _, id := range required {
		if !present[id] {
			return id, true
		}
	}

	for _, id := range optional {
		if !present[id] {
			return id, true
		}
	}

	return SignerID{}, false
}
