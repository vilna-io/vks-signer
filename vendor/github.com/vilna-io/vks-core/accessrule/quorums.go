package accessrule

import (
	"bytes"
	"fmt"
	"math"
	"slices"
)

// MinimalQuorums returns every authorized set from which no member can be
// removed without losing authorization: Required, plus every Threshold-sized
// combination of Optional. The result is in canonical order — members sorted
// by ID within each quorum, quorums sorted lexicographically by their
// members — so two callers building the same rule independently compile the
// same manifest.
//
// The participant limit is checked before enumeration, even for unvalidated
// inputs. Otherwise a hostile rule could trigger combinatorial work before
// validation rejects it. The binomial calculation also checks for overflow.
func (r Rule) MinimalQuorums() ([]Quorum, error) {
	if total := len(r.Required) + len(r.Optional); total > MaxParticipants {
		return nil, fmt.Errorf(
			"%w: rule names %d signers, exceeds the maximum of %d participants",
			ErrRuleInvalid,
			total,
			MaxParticipants,
		)
	}

	if r.Threshold < 0 || r.Threshold > len(r.Optional) {
		return nil, fmt.Errorf(
			"%w: threshold %d is out of range for %d optional signers", ErrRuleInvalid, r.Threshold, len(r.Optional))
	}

	if count := binomial(len(r.Optional), r.Threshold); count > MaxQuorums {
		return nil, fmt.Errorf(
			"%w: rule has %d minimal quorums, exceeds the maximum of %d", ErrRuleInvalid, count, MaxQuorums)
	}

	combos := combinations(r.Optional, r.Threshold)

	quorums := make([]Quorum, 0, len(combos))
	for _, combo := range combos {
		q := make(Quorum, 0, len(r.Required)+len(combo))
		q = append(q, r.Required...)
		q = append(q, combo...)
		sortIDs(q)
		quorums = append(quorums, q)
	}

	slices.SortFunc(quorums, compareQuorums)

	return quorums, nil
}

// MinSigningSetSize is the number of signers in the smallest authorized set:
// every Required signer plus Threshold Optional ones. Every minimal quorum
// has exactly this size. It reads the rule as given and is meaningful only
// for a rule that passed Validate.
func (r Rule) MinSigningSetSize() int { return len(r.Required) + r.Threshold }

// Authorizes reports whether set is an authorized quorum: it contains every
// Required signer and at least Threshold members of Optional. Unlike
// MinimalQuorums, set need not be minimal or even a quorum this rule would
// produce itself — this is what lets property tests check that shrinking a
// minimal quorum by one member always loses authorization.
func (r Rule) Authorizes(set []SignerID) bool {
	present := make(map[SignerID]bool, len(set))
	for _, id := range set {
		present[id] = true
	}

	for _, id := range r.Required {
		if !present[id] {
			return false
		}
	}

	matched := 0
	for _, id := range r.Optional {
		if present[id] {
			matched++
		}
	}

	return matched >= r.Threshold
}

// Canonicalize returns a copy with Required and Optional sorted by raw signer ID
// bytes, so hashes do not depend on the caller's insertion order.
func (r Rule) Canonicalize() Rule {
	required := append([]SignerID{}, r.Required...)
	optional := append([]SignerID{}, r.Optional...)
	sortIDs(required)
	sortIDs(optional)

	return Rule{Required: required, Optional: optional, Threshold: r.Threshold}
}

// combinations returns every size-element subset of items, preserving items'
// relative order within each subset. It assumes 0 <= size <= len(items);
// callers check that range first so the count can be bounded against
// MaxQuorums before this runs.
func combinations(items []SignerID, size int) []Quorum {
	if size == 0 {
		return []Quorum{{}}
	}

	if size > len(items) {
		return nil
	}

	var out []Quorum

	var choose func(start int, chosen Quorum)
	choose = func(start int, chosen Quorum) {
		if len(chosen) == size {
			combo := make(Quorum, len(chosen))
			copy(combo, chosen)
			out = append(out, combo)

			return
		}

		for i := start; i <= len(items)-(size-len(chosen)); i++ {
			choose(i+1, append(chosen, items[i]))
		}
	}

	choose(0, make(Quorum, 0, size))

	return out
}

// binomialOverflowSentinel is what binomial returns once its running
// product would overflow int arithmetic, instead of letting the overflow
// silently wrap around to a small or negative value that could slip past a
// "> MaxQuorums" comparison undetected -- exactly what let
// MinimalQuorums's guard pass a rule whose true combination count was
// beyond astronomical (C(62,28) ≈ 3.5×10^17, well inside int64's range,
// but the incremental product this function computes overflows int64
// during intermediate steps well before cancelling back down to that
// value). Every caller only ever asks "is this bigger than a small bound",
// never the exact value once it is this large, so an arbitrarily large but
// definite sentinel serves exactly as well as the true count would.
const binomialOverflowSentinel = math.MaxInt

// binomial returns C(total, size), the number of size-element subsets of a
// total-element set, or 0 if size is out of range. It is computed directly,
// without first building any subset, so MinimalQuorums can reject a rule
// whose combination count exceeds MaxQuorums before doing combinatorial work
// proportional to that count.
//
// The MinimalQuorums participant-count guard is meant to keep total small
// in practice, but this function does not trust that: it detects overflow
// at every multiplication step and returns binomialOverflowSentinel rather
// than a wrapped-around value, so it stays a correct (if imprecise once
// astronomically large) answer for every total and size, not only the ones
// a caller was supposed to have bounded first.
func binomial(total, size int) int {
	if size < 0 || size > total {
		return 0
	}

	choose := min(size, total-size)

	result := 1
	for i := range choose {
		numer := result * (total - i)
		if numer/(total-i) != result {
			// The multiplication overflowed int: reversing it via integer
			// division no longer reproduces result. The true coefficient is
			// already far larger than anything a caller compares it
			// against, so there is nothing left to compute correctly.
			return binomialOverflowSentinel
		}

		result = numer / (i + 1)
	}

	return result
}

// sortIDs sorts ids in place by raw UUID bytes.
func sortIDs(ids []SignerID) {
	slices.SortFunc(ids, compareIDs)
}

// compareIDs orders two signer IDs by their raw bytes, matching
// bytes.Compare's contract: negative if a < b, zero if equal, positive if
// a > b.
func compareIDs(a, b SignerID) int {
	return bytes.Compare(a[:], b[:])
}

// compareQuorums orders two quorums lexicographically by their (already
// ID-sorted) members: the first differing member decides, and a quorum that
// is a strict prefix of another sorts first.
func compareQuorums(a, b Quorum) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := compareIDs(a[i], b[i]); c != 0 {
			return c
		}
	}

	return len(a) - len(b)
}
