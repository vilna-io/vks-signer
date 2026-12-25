package signer

import (
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

func ProvideTransferLibrary(b *cbmpc.Backend) transferservice.Library { return b }

func ProvideTransferCustody(c *keyprotector.SignerCustodian) transferservice.Custody { return c.Restore() }
