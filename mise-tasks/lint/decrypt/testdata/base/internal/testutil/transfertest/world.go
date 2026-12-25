// Package transfertest composes the live service for tests, which converts
// the adapter and the custodian to the service's ports.
package transfertest

import (
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

func World(b *cbmpc.Backend, c *keyprotector.SignerCustodian) (*transferservice.Issuer, *transferservice.Restorer) {
	return transferservice.New(b, c.Restore())
}
