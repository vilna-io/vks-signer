package pairing_service

import (
	"time"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubenrollment"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var (
	_ HubPairingRepository = (*postgres.HubPairingRepo)(nil)
	_ Manager              = (*postgres.Manager)(nil)
	_ Identity             = (*keyprotector.APICustodian)(nil)
	_ Enrollment           = (*hubenrollment.Client)(nil)
	_ AuditAppender        = (*auditservice.Service)(nil)
)

func ProvideHubPairingRepository(repo *postgres.HubPairingRepo) HubPairingRepository { return repo }

func ProvideManager(manager *postgres.Manager) Manager { return manager }

func ProvideIdentity(custodian *keyprotector.APICustodian) Identity { return custodian }

func ProvideEnrollment(client *hubenrollment.Client) Enrollment { return client }

func ProvideAuditAppender(service *auditservice.Service) AuditAppender { return service }

// ProvideAttemptTTL is the cap this process puts on how long a manager's
// enrollment token may sit in its memory, independently of the window the Hub
// offered.
func ProvideAttemptTTL(cfg config.PairingConfig) time.Duration { return cfg.AttemptTTL }

// ProvideClock is the wall clock in production. Tests hand the service their
// own so an expiry is a decision rather than a sleep.
func ProvideClock() Clock { return time.Now }

var _ Authorizer = (*auth_service.Service)(nil)

func ProvideAuthorizer(service *auth_service.Service) Authorizer { return service }
