// Package signer holds this node's own identity as a domain value: who it is
// to the hub, to cb-mpc and to every artifact it signs.
//
// Errors: class 2 sentinels name which rule a value broke and are not branched
// on: ErrIdentityNotInitialized.
package signer
