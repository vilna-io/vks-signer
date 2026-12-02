package vault_service

import (
	"time"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var (
	_ Repository    = (*postgres.VaultRepo)(nil)
	_ Manager       = (*postgres.Manager)(nil)
	_ AuditAppender = (*auditservice.Service)(nil)
	_ Identity      = (*keyprotector.APICustodian)(nil)
)

func ProvideRepository(repo *postgres.VaultRepo) Repository { return repo }

func ProvideManager(manager *postgres.Manager) Manager { return manager }

// ProvideIdentity narrows the custodian to the one signing domain a vault
// decision may use. Only the API process holds a custodian that can sign one
// at all: the signer process binds this port to a value that refuses
// (internal/workers/announcement_responder).
func ProvideIdentity(custodian *keyprotector.APICustodian) Identity { return custodian }

// ProvideAuditAppender binds the append-only chain. The decision transaction
// is the caller: audit_service opens none of its own.
func ProvideAuditAppender(service *auditservice.Service) AuditAppender { return service }

// ProvideClock is the wall clock in production. Tests hand the service their
// own so an expired window is a decision rather than a sleep.
func ProvideClock() Clock { return time.Now }

var _ Authorizer = (*auth_service.Service)(nil)

func ProvideAuthorizer(service *auth_service.Service) Authorizer { return service }
