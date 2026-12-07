// Package transactioncontext holds what a context lookup of a transaction's inputs
// reported: for each input the outpoint, the amount and script found, or the reason the
// lookup could not answer.
//
// Kind: fact.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 3 here: ErrInvalidReason (a generated enum parse refusal). The
// package declares no other sentinel.
package transactioncontext
