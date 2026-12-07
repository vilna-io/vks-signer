// Package secret owns the stable sealed storage value and authenticated-data
// vocabulary used at the signer's domain boundary.
//
// Errors: class 1 sentinels are the ones a caller outside this package branches
// on with errors.Is to choose its answer: ErrSealedShapeInvalid. Class 2
// sentinels name which rule a value broke and are not branched on:
// ErrInvalidKind (a generated enum parse refusal). The refusal to serialize a
// Buf is package-local and never branched on.
package secret
