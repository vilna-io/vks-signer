// Package transfer owns the vocabulary of a change of access of an existing
// account's key to a later version of its vault.
//
// A hub is untrusted and may send anything. Nothing here carries a value the
// hub chose back to it as text.
//
// The package reads no clock and does no I/O: whatever depends on time takes
// the instant as a parameter.
//
// Kind: value object.
package transfer
