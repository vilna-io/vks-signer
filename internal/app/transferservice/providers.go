package transferservice

import (
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The adapters that turn infrastructure types into this package's ports.
// Descriptors and ShareReader have no provider here: the adapters that
// satisfy them are the crypto backend and the share custody, which only the
// signer process links, so their bindings belong to that process's
// composition root.

var (
	_ Manager      = (*postgres.Manager)(nil)
	_ VaultLocker  = (*postgres.VaultRepo)(nil)
	_ Versions     = (*postgres.VaultVersionRepo)(nil)
	_ Settings     = (*postgres.SettingsRepo)(nil)
	_ Accounts     = (*postgres.AccountRepo)(nil)
	_ Epochs       = (*postgres.EpochRepo)(nil)
	_ Shares       = (*postgres.KeyShareRepo)(nil)
	_ Certificates = (*postgres.CertificateRepo)(nil)
	_ Counts       = (*postgres.CountRepo)(nil)
	_ Runs         = (*postgres.CeremonyAttemptRepo)(nil)
	_ Transactions = (*postgres.TransactionRepo)(nil)
	_ Identity     = (*keyprotector.SignerCustodian)(nil)
	_ Signer       = (*keyprotector.SignerCustodian)(nil)
	_ Auditor      = (*auditservice.Chain)(nil)
)

func ProvideManager(manager *postgres.Manager) Manager { return manager }

func ProvideVaultLocker(repo *postgres.VaultRepo) VaultLocker { return repo }

func ProvideVersions(repo *postgres.VaultVersionRepo) Versions { return repo }

func ProvideSettings(repo *postgres.SettingsRepo) Settings { return repo }

func ProvideAccounts(repo *postgres.AccountRepo) Accounts { return repo }

func ProvideEpochs(repo *postgres.EpochRepo) Epochs { return repo }

func ProvideShares(repo *postgres.KeyShareRepo) Shares { return repo }

func ProvideCertificates(repo *postgres.CertificateRepo) Certificates { return repo }

func ProvideCounts(repo *postgres.CountRepo) Counts { return repo }

func ProvideRuns(repo *postgres.CeremonyAttemptRepo) Runs { return repo }

func ProvideTransactions(repo *postgres.TransactionRepo) Transactions { return repo }

func ProvideIdentity(custodian *keyprotector.SignerCustodian) Identity { return custodian }

func ProvideSigner(custodian *keyprotector.SignerCustodian) Signer { return custodian }

func ProvideAuditor(chain *auditservice.Chain) Auditor { return chain }
