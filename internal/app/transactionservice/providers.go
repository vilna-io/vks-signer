package transactionservice

import (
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
	_ AuditAppender          = (*auditservice.Chain)(nil)
	_ Identity               = (*keyprotector.APICustodian)(nil)
)

func ProvideRepository(repo *postgres.TransactionRepo) Repository { return repo }

func ProvideManager(manager *postgres.Manager) Manager { return manager }

// ProvideAnnouncementAccounts is the account row as the announcements use
// it: the by-account repository, narrowed to the read the view step computes
// an intent from and the lock the unit that ends a signing attempt takes. It
// runs inside the caller's transaction, like every port here.
func ProvideAnnouncementAccounts(repo *postgres.AccountRepo) AnnouncementAccounts { return repo }

// ProvideIdentity narrows the custodian to the one signing domain a
// transaction decision may use.
func ProvideIdentity(custodian *keyprotector.APICustodian) Identity { return custodian }

// ProvideAnnouncementIdentity narrows the signer process's custodian to the
// public half of its identity, which is all an announcement reads.
func ProvideAnnouncementIdentity(custodian *keyprotector.SignerCustodian) AnnouncementIdentity {
	return custodian
}

// ProvideAuditAppender binds the append-only chain. The announcing transaction
// is the caller: auditservice opens none of its own.
func ProvideAuditAppender(chain *auditservice.Chain) AuditAppender { return chain }

// ProvideHumanAuditAppender binds the same chain's attributed append. The
// decision transaction is the caller.
func ProvideHumanAuditAppender(chain *auditservice.Chain) HumanAuditAppender { return chain }

// Bind the announcement ports beside their owning application service.

func ProvideAnnouncementRepository(repo *postgres.TransactionRepo) AnnouncementRepository {
	return repo
}

func ProvideAttemptRepository(repo *postgres.CeremonyAttemptRepo) AttemptRepository { return repo }

var _ Authorizer = (*authservice.Service)(nil)

func ProvideAuthorizer(service *authservice.Service) Authorizer { return service }
