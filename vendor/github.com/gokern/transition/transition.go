package transition

import (
	"errors"
	"fmt"
	"slices"

	"github.com/gokern/werr/v2"
)

// ErrForbidden matches, under [errors.Is], every refusal that [Table.Check]
// returns.
var ErrForbidden = errors.New("transition: forbidden")

// Error is the refusal of one move. It names both states and matches
// [ErrForbidden] under [errors.Is]; recover it with [errors.As] to read From
// and To.
type Error[S ~string] struct {
	From S
	To   S
}

// Error reports the refused move.
func (e *Error[S]) Error() string {
	return fmt.Sprintf("transition: forbidden move from %q to %q", string(e.From), string(e.To))
}

// Is reports whether target is [ErrForbidden].
func (*Error[S]) Is(target error) bool {
	return target == ErrForbidden
}

// Table is an immutable transition table. The zero value has no states and
// refuses every move.
type Table[S ~string] struct {
	edges map[S][]S
}

// New builds a table from a map of each state to the states it may move to.
// A state with a nil or empty list is terminal. A self-edge is a state listing
// itself.
//
// New panics when the table is malformed: a target that is not a key of the
// map, or a target listed twice for one state. The table is static program
// data, so a malformed one is a programming defect. The input map is copied.
func New[S ~string](edges map[S][]S) Table[S] {
	own := make(map[S][]S, len(edges))

	for from, targets := range edges {
		seen := make(map[S]struct{}, len(targets))

		for _, target := range targets {
			if _, ok := edges[target]; !ok {
				panic(fmt.Sprintf(
					"transition: state %q is the target of %q but is not declared",
					string(target),
					string(from),
				))
			}

			if _, dup := seen[target]; dup {
				panic(
					fmt.Sprintf(
						"transition: state %q lists %q twice",
						string(from),
						string(target),
					),
				)
			}

			seen[target] = struct{}{}
		}

		own[from] = slices.Clone(targets)
	}

	return Table[S]{edges: own}
}

// Allows reports whether the table lists the move from one state to another.
// A state the table does not declare allows nothing.
func (t Table[S]) Allows(from, to S) bool {
	return slices.Contains(t.edges[from], to)
}

// Next returns the states reachable from a state in one move, in the order the
// table lists them. The result is a copy; it is nil for a terminal or an
// undeclared state.
func (t Table[S]) Next(from S) []S {
	targets := t.edges[from]
	if len(targets) == 0 {
		return nil
	}

	return slices.Clone(targets)
}

// Terminal reports whether a state has no outgoing move. A state the table
// does not declare is terminal too: nothing can leave it.
func (t Table[S]) Terminal(state S) bool {
	return len(t.edges[state]) == 0
}

// Check returns nil when the table allows the move and otherwise an
// [*Error] that matches [ErrForbidden].
func (t Table[S]) Check(from, to S) error {
	if t.Allows(from, to) {
		return nil
	}

	return werr.Wrap(&Error[S]{From: from, To: to})
}
