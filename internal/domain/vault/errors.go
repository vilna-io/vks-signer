package vault

import "errors"

// ErrInvalidVault reports input NewVault will not turn into an invitation:
// one the vaults table's own constraints would refuse.
var ErrInvalidVault = errors.New("a vault cannot be built from this input")
