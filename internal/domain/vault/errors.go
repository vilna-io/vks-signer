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
