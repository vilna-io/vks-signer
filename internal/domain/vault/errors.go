package vault

import "errors"

// ErrInvalidVault reports input NewVault will not turn into an invitation:
// one the vaults table's own constraints would refuse.
var ErrInvalidVault = errors.New("a vault cannot be built from this input")

// ErrInvalidAccountVersion reports an account AccountsLosingSigning cannot
// judge: its vault version fails validation or belongs to another vault, or
// the account is given twice.
var ErrInvalidAccountVersion = errors.New("an account's vault version cannot be judged")

// ErrInvalidProposal reports a proposed vault version that fails validation,
// so no account can be judged against it.
var ErrInvalidProposal = errors.New("the proposed vault version cannot be judged")

// ErrLineageMismatch reports a lineage a node joining the vault cannot take a
// proposal on (CheckNewcomerLineage): it does not verify, its root is not a
// first-layout first version, or it does not end at the version the proposal
// follows.
var ErrLineageMismatch = errors.New("the lineage does not lead to the proposed version")

// ErrHeldLineageBusy reports that another unit holds the lineage already held
// for the vault, which it is deleting. Nothing is held; the lineage may be
// held again once that unit has ended.
var ErrHeldLineageBusy = errors.New("the lineage held for the vault is being changed by another unit")

// ErrLineageEntryStored reports a lineage entry already stored as a version
// of its own (a proposal, a final version, anything but a lineage entry of
// the vault). Nothing is stored: an entry is never written over such a row.
var ErrLineageEntryStored = errors.New("a lineage entry is already stored as a version of its own")

// ErrVaultJoining reports a first version announced for a vault id the node
// holds as a vault it is joining through a later version: a vault has one
// first version, and the one the node holds came with the lineage.
var ErrVaultJoining = errors.New("the vault id names a vault this node is joining through a later version")

// ErrIncompleteMemory reports a read the node's memory of a vault cannot
// answer in full: a decision or an invitation names a version, or a version
// names a previous version, the memory does not hold exactly once. Nothing
// is answered with less than the node holds.
var ErrIncompleteMemory = errors.New("the vault's memory does not hold a version it names")

// ErrUndecodableMemory reports a row of the node's memory of a vault that was
// read and does not decode. The read itself succeeded, so the failure is the
// row's and not the database's: a caller that reads many vaults may set that
// one vault aside and go on with the others.
var ErrUndecodableMemory = errors.New("a stored row of the vault's memory does not decode")
