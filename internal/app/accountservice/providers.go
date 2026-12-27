package accountservice

import (
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The adapters that turn infrastructure types into this package's ports. The
// descriptors seam has no provider here by design: the adapter that satisfies
// it is the crypto backend, which only the signer process links, so the
// binding belongs to that process's composition root.

var (
	_ AccountReader     = (*postgres.AccountRepo)(nil)
	_ AccountRepository = (*postgres.AccountRepo)(nil)
	_ Accounts          = (*postgres.AccountRepo)(nil)
	_ CloseMaterials    = (*postgres.MaterialRepo)(nil)
	_ Materials         = (*postgres.MaterialRepo)(nil)
	_ CloseEpochs       = (*postgres.EpochRepo)(nil)
	_ Epochs            = (*postgres.EpochRepo)(nil)
	_ Attempts          = (*postgres.CeremonyAttemptRepo)(nil)
	_ SelfTestLoss      = (*postgres.SelfTestRepo)(nil)
	_ SigningLeftBehind = (*postgres.TransactionRepo)(nil)
	_ Certificates      = (*postgres.CertificateRepo)(nil)
	_ Acceptances       = (*postgres.AcceptanceRepo)(nil)
	_ VaultLocker       = (*postgres.VaultRepo)(nil)
	_ OutermostManager  = (*postgres.Manager)(nil)
	_ VersionReader     = (*postgres.VaultVersionRepo)(nil)
	_ SettingsReader    = (*postgres.SettingsRepo)(nil)
	_ Manager           = (*postgres.Manager)(nil)
	_ AuditAppender     = (*auditservice.Chain)(nil)
)

// The manager-facing service's own port.

func ProvideAccountReader(repo *postgres.AccountRepo) AccountReader { return repo }

// The lifecycle's own ports.

func ProvideAccountRepository(repo *postgres.AccountRepo) AccountRepository { return repo }

func ProvideCloseMaterials(repo *postgres.MaterialRepo) CloseMaterials { return repo }

func ProvideCloseEpochs(repo *postgres.EpochRepo) CloseEpochs { return repo }

func ProvideVersionReader(repo *postgres.VaultVersionRepo) VersionReader { return repo }

func ProvideSettingsReader(repo *postgres.SettingsRepo) SettingsReader { return repo }

// The ceremony half's ports. They read and write the same tables through
// different method sets, because what a ceremony does to an account is not
// what the manager's surface reads from it.

func ProvideAccounts(repo *postgres.AccountRepo) Accounts { return repo }

func ProvideEpochs(repo *postgres.EpochRepo) Epochs { return repo }

func ProvideAttempts(repo *postgres.CeremonyAttemptRepo) Attempts { return repo }

func ProvideSelfTestLoss(repo *postgres.SelfTestRepo) SelfTestLoss { return repo }

func ProvideSigningLeftBehind(repo *postgres.TransactionRepo) SigningLeftBehind { return repo }

func ProvideMaterials(repo *postgres.MaterialRepo) Materials { return repo }

func ProvideCertificates(repo *postgres.CertificateRepo) Certificates { return repo }

func ProvideAcceptances(repo *postgres.AcceptanceRepo) Acceptances { return repo }

func ProvideVaultLocker(repo *postgres.VaultRepo) VaultLocker { return repo }

func ProvideOutermostManager(manager *postgres.Manager) OutermostManager { return manager }

// ProvideCertificateIdentity adapts the signer process's own custodian to the
// ceremonies' signing port. Accepting a certificate is not a manager action,
// which is why this method lives on the signer custodian rather than the
// API's.
func ProvideCertificateIdentity(custodian *keyprotector.SignerCustodian) CertificateIdentity {
	return custodian
}

// The two ports both halves share.

func ProvideManager(manager *postgres.Manager) Manager { return manager }

func ProvideAuditAppender(service *auditservice.Chain) AuditAppender { return service }

var _ Admission = (*Lifecycle)(nil)

// ProvideAdmission binds the admission door to the service that implements
// both of its halves.
func ProvideAdmission(lifecycle *Lifecycle) Admission { return lifecycle }

func ProvideAuthorizer(service *authservice.Service) Authorizer { return service }
