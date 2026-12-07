// Package settings holds the manager-owned addressing singleton this signer
// is known by: its name, what the Hub last answered about that name, and the
// ceiling on how many accounts it may hold.
//
// Errors: class 2 sentinels name which rule a value broke and are not branched
// on: ErrInvalidHubNameStatus (a generated enum parse refusal).
package settings
