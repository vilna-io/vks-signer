package transferservice

import (
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var (
	_ Manager       = (*postgres.Manager)(nil)
	_ VaultLocker   = (*postgres.VaultRepo)(nil)
	_ Versions      = (*postgres.VaultVersionRepo)(nil)
	_ AccountReader = (*postgres.AccountRepo)(nil)
	_ HistoryStore  = (*postgres.HistoryRepo)(nil)
	_ Signer        = (*keyprotector.SignerCustodian)(nil)
)
