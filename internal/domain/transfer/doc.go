// Package transfer owns the vocabulary of a transfer of an existing account's
// key to a later version of its vault: the tries the node admitted, the parts
// it issued as a seat's issuer from an encrypted backup, the shares it
// restored as a seat's new holder, the final certificates it keeps as the
// history of accounts, held or not, the key attestations it signs for a
// try, the self-tests it runs for a try with the quorums that may run them,
// and the outcomes it answers a hub with.
//
// A hub is untrusted and may send anything. Nothing here carries a value the
// hub chose back to it as text: a Reason is the node's own word for why it
// refused or stayed silent.
//
// The package reads no clock and does no I/O: whatever depends on time takes
// the instant as a parameter. A signed artifact is held as its own Signed pair
// and converted at the edge of the layer that stores or sends it.
//
// Kind: value object.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrTryGone, ErrAttemptReused and
// ErrShareAttested (nothing was stored). Class 3 here: the ErrInvalid<Type>
// parse refusals of the generated enums. A refusal of a hub frame is not an
// error: it is a Refusal or a silent Reason in an Outcome.
package transfer
