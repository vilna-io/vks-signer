package transferservice

import (
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

func ProvideTransferLibrary(b *cbmpc.Backend) Library { return b }

func ProvideTransferCustody(c *keyprotector.SignerCustodian) Custody { return c.Restore() }
