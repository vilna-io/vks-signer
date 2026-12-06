package transactionservice

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var (
	_ Repository             = (*postgres.TransactionRepo)(nil)
	_ AnnouncementRepository = (*postgres.TransactionRepo)(nil)
	_ AttemptRepository      = (*postgres.CeremonyAttemptRepo)(nil)
	_ AnnouncementAccounts   = (*postgres.AccountRepo)(nil)
	_ Manager                = (*postgres.Manager)(nil)
	_ AuditAppender          = (*auditservice.Service)(nil)
	_ Identity               = (*keyprotector.APICustodian)(nil)
)

func ProvideRepository(repo *postgres.TransactionRepo) Repository { return repo }

func ProvideManager(manager *postgres.Manager) Manager { return manager }

// ProvideAnnouncementAccounts is the account read the view step computes
// an intent from: the by-account repository, narrowed to the one method an
// announcement uses. It reads inside the caller's transaction, like every
// port here.
func ProvideAnnouncementAccounts(repo *postgres.AccountRepo) AnnouncementAccounts { return repo }

// ProvideIdentity narrows the custodian to the one signing domain a
// transaction decision may use.
func ProvideIdentity(custodian *keyprotector.APICustodian) Identity { return custodian }

// ProvideAuditAppender binds the append-only chain. The decision transaction
// is the caller: auditservice opens none of its own.
func ProvideAuditAppender(service *auditservice.Service) AuditAppender { return service }

// ProvideClock is the wall clock in production. Tests hand the service their
// own so an expired window is a decision rather than a sleep.
func ProvideClock() Clock { return time.Now }

// Bind the announcement ports beside their owning application service.

func ProvideAnnouncementRepository(repo *postgres.TransactionRepo) AnnouncementRepository {
	return repo
}

func ProvideAttemptRepository(repo *postgres.CeremonyAttemptRepo) AttemptRepository { return repo }

var _ Authorizer = (*authservice.Service)(nil)

func ProvideAuthorizer(service *authservice.Service) Authorizer { return service }
