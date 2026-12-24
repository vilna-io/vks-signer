package transferservice

import (
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

type restorer interface{ RestoreShare() []byte }

func ProvideTransferLibrary(b *cbmpc.Backend) Library {
	var r restorer = b

	_ = restorer(b)
	_ = r

	return b
}

func ProvideTransferCustody(c *keyprotector.SignerCustodian) Custody { return c.Restore() }
