// Package settings holds the manager-owned addressing singleton this signer
// is known by: its name, what the Hub last answered about that name, and the
// ceiling on how many accounts it may hold.
//
// Kind: value object.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 1 here: the signer name and settings-ceiling refusals,
// which ParseName and NewSettings wrap in their errorz codes. Class 3 here:
// ErrInvalidHubNameStatus (a generated enum parse refusal).
package settings
