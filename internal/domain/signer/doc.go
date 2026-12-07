// Package signer holds this node's own identity as a domain value: who it is
// to the hub, to cb-mpc and to every artifact it signs.
//
// Kind: value object.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 3 here: ErrIdentityNotInitialized.
package signer
