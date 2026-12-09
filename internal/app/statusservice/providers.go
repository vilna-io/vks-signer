package statusservice

import (
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

var _ IdentityReader = (*keyprotector.APICustodian)(nil)

// ProvideIdentityReader hands the API custodian to the status as the read-only
// surface it declares. The custodian can also sign; the interface is what
// keeps that capability out of the status's reach.
func ProvideIdentityReader(custodian *keyprotector.APICustodian) IdentityReader { return custodian }
