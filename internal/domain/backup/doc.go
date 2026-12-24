// Package backup owns the node's side of share backups: the recovery keys it
// issued and the ones it saw announced, the backup rounds of the accounts it
// takes part in backing up, the copies it verified and the pins of each seat's
// own public share, with the pure rules that judge what a hub sends about them.
//
// A hub is untrusted and may send anything. Every rule here that judges a hub
// message refuses, and never panics on, any input: a zero value, an id from the
// far future or past, a missing key.
//
// The package reads no clock: whatever depends on time takes the instant as a
// parameter. It imports no sibling domain package, so a signed artifact is held
// here as its own Signed pair and converted at the edge of the layer that
// stores or sends it.
//
// Kind: value object.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrRoundNotInState (a stored round was not
// moved forward), ErrVaultJoining, ErrLowerIssue and ErrAccountInAnotherVault
// (nothing was recorded), and ErrUndecodableKey (a stored recovery key was read
// and did not decode). Class 3 here: ErrInvalidResult (a stored result is not this
// package's encoding), ErrInvalidProposal, ErrInvalidChain and
// ErrInvalidAccount (AccountsLosingRestorability was given input it cannot
// judge) and the ErrInvalid<Type> parse refusals of the generated enums. A
// refusal of a hub message is not an error: it is a Refusal value.
package backup
