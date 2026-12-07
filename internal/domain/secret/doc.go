// Package secret owns the stable sealed storage value and authenticated-data
// vocabulary used at the signer's domain boundary.
//
// Kind: leaf.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 2 here: ErrSealedShapeInvalid. Class 3 here:
// ErrInvalidKind (a generated enum parse refusal) and errMustNotSerialize, the refusal
// to serialize a Buf.
package secret
