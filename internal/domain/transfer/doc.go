// Package transfer owns the rules of a change of access: the judgement that
// admits a change manifest of an existing account, moving its key to the
// holders of a later version of its vault, or refuses it for one reason.
//
// A hub is untrusted and may send anything. A change is judged on the frame
// and on the node's own records the caller read for it, and a refusal's
// reason comes from those records; nothing here carries a value the hub chose
// back to it as text.
//
// The package reads no clock and does no I/O: whatever depends on time takes
// the instant as a parameter.
//
// Kind: value object.
package transfer
