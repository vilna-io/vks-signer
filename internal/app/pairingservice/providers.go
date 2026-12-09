package pairingservice

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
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
	_ AuditAppender        = (*auditservice.Chain)(nil)
	_ HumanAuditAppender   = (*auditservice.Chain)(nil)
	_ SignerRow            = (*postgres.SettingsRepo)(nil)
)

func ProvideHubPairingRepository(repo *postgres.HubPairingRepo) HubPairingRepository { return repo }

func ProvideManager(manager *postgres.Manager) Manager { return manager }

func ProvideIdentity(custodian *keyprotector.APICustodian) Identity { return custodian }

func ProvideEnrollment(client *hubenrollment.Client) Enrollment { return client }

func ProvideAuditAppender(chain *auditservice.Chain) AuditAppender { return chain }

func ProvideHumanAuditAppender(chain *auditservice.Chain) HumanAuditAppender { return chain }

// ProvideAttemptTTL is the cap this process puts on how long a manager's
// enrollment token may sit in its memory, independently of the window the Hub
// offered.
func ProvideAttemptTTL(cfg config.PairingConfig) time.Duration { return cfg.AttemptTTL }

func ProvideSignerRow(repo *postgres.SettingsRepo) SignerRow { return repo }

var _ Authorizer = (*authservice.Service)(nil)

func ProvideAuthorizer(service *authservice.Service) Authorizer { return service }
