// Package vault owns the vaults this signer takes part in: the invitation to a
// vault's first version and its exact signed decision artifact, the later
// versions of the vault with their invitations, and Memory, the node's view of
// everything it knows about one vault (its chain of final versions, the
// versions it stored, its live acceptances, the participants it knows and the
// ones it removed). A later version never rewrites the vault row: the row stays
// the first version, and every later version is a Version beside it.
//
// A transfer moves an existing account's key to the node's current final
// version of its vault. Memory judges the version a transfer names
// (TargetState: only the current final version naming no removed participant
// is current), places versions on the chain (ChainIndex), and decides whether
// the holder of a seat may take the seat's share as its new holder
// (EligibleNewHolder: it holds that seat and no other, without a gap, up to
// the version). SameHolder tells whether two participants are one holder, the
// test of whether the node keeps its seat from one version to the next.
// HolderKeys reads the holders' identity keys of a version from sources the
// node verified itself.
//
// The package reads no clock: whatever depends on time takes the instant as a
// parameter.
//
// Kind: entity.
//
// Errors: three classes. Class 1 is a refusal a client sees, carried by a public
// code sentinel in internal/errorz; class 2 is an outcome or vocabulary a
// consumer classifies with errors.Is; class 3 is an internal contract violation,
// never public. Class 3 here: ErrInvalidVault (the constructor refused its
// input), ErrInvalidAccountVersion and ErrInvalidProposal (AccountsLosingSigning
// was given input it cannot judge) and the ErrInvalid<Type> parse refusals of
// the generated enums.
//
// Class 2 here: ErrLineageMismatch (CheckNewcomerLineage refused a lineage)
// and ErrUndecodableMemory (a stored row of a vault read and did not decode).
//
// A refused state edge has no client path: it stays a wrapped *transition.Error
// (class 2), matched by errors.Is(err, transition.ErrForbidden), with no package
// sentinel.
package vault
