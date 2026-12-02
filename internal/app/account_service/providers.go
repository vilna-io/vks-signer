package account_service

import (
	"time"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The adapters that turn infrastructure types into this package's ports. The
// descriptors seam has no provider here by design: the adapter that satisfies
// it is the crypto backend, which only the signer process links, so the
// binding belongs to that process's composition root.

var (
	_ AccountRepository = (*postgres.AccountRepo)(nil)
	_ Accounts          = (*postgres.AccountRepo)(nil)
	_ CloseMaterials    = (*postgres.MaterialRepo)(nil)
	_ Materials         = (*postgres.MaterialRepo)(nil)
	_ CloseEpochs       = (*postgres.EpochRepo)(nil)
	_ Epochs            = (*postgres.EpochRepo)(nil)
	_ Attempts          = (*postgres.CeremonyAttemptRepo)(nil)
	_ Certificates      = (*postgres.CertificateRepo)(nil)
	_ VaultReader       = (*postgres.VaultRepo)(nil)
	_ SettingsReader    = (*postgres.SettingsRepo)(nil)
	_ Manager           = (*postgres.Manager)(nil)
	_ AuditAppender     = (*auditservice.Service)(nil)
)

// The manager-facing service's own ports.

func ProvideAccountRepository(repo *postgres.AccountRepo) AccountRepository { return repo }

func ProvideCloseMaterials(repo *postgres.MaterialRepo) CloseMaterials { return repo }

func ProvideCloseEpochs(repo *postgres.EpochRepo) CloseEpochs { return repo }

func ProvideVaultReader(repo *postgres.VaultRepo) VaultReader { return repo }

func ProvideSettingsReader(repo *postgres.SettingsRepo) SettingsReader { return repo }

// The ceremony half's ports. They read and write the same tables through
// different method sets, because what a ceremony does to an account is not
// what the manager's surface reads from it.

func ProvideAccounts(repo *postgres.AccountRepo) Accounts { return repo }

func ProvideEpochs(repo *postgres.EpochRepo) Epochs { return repo }

func ProvideAttempts(repo *postgres.CeremonyAttemptRepo) Attempts { return repo }

func ProvideMaterials(repo *postgres.MaterialRepo) Materials { return repo }

func ProvideCertificates(repo *postgres.CertificateRepo) Certificates { return repo }

// ProvideCertificateIdentity adapts the signer process's own custodian to the
// ceremonies' signing port. Accepting a certificate is not a manager action,
// which is why this method lives on the signer custodian rather than the
// API's.
func ProvideCertificateIdentity(custodian *keyprotector.SignerCustodian) CertificateIdentity {
	return custodian
}

// The two ports both halves share.

func ProvideManager(manager *postgres.Manager) Manager { return manager }

func ProvideAuditAppender(service *auditservice.Service) AuditAppender { return service }

func ProvideClock() Clock { return time.Now }

var _ Admission = (*Service)(nil)

// ProvideAdmission binds the admission door to the service that implements
// both of its halves. It is the one app-to-app binding inside this package:
// the two types are the manager's use case and the signer's, and the composite
// that commits an announcement in one transaction needs both.
func ProvideAdmission(service *Service) Admission { return service }

func ProvideAuthorizer(service *auth_service.Service) Authorizer { return service }
