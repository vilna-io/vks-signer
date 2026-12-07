// Package transition holds the allowed moves of a state machine as one table
// and refuses every other move with one error.
//
// A [Table] maps each state to the states it may move to. A state with an
// empty list is terminal; a move from a state to itself is allowed only when
// the table lists it. [New] validates the table once, so a state that is
// named as a target but is not declared as a key fails at construction, not at
// the first command that reaches it.
//
// [Table.Check] returns nil for an allowed move and otherwise an [*Error]
// carrying both states. Every such error matches [ErrForbidden] under
// [errors.Is], so a caller classifies the refusal without knowing the state
// type, and joins it with its own sentinel to decide what the refusal means
// to its clients.
//
// The table decides legality only. Guards that depend on more than the two
// states belong to the command that calls [Table.Check].
package transition
