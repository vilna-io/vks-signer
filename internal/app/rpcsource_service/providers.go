package rpcsource_service

import (
	"time"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func ProvideManager(m *postgres.Manager) Manager             { return m }
func ProvideAuthorizer(a *auth_service.Service) Authorizer   { return a }
func ProvideRepository(r *postgres.RPCSourceRepo) Repository { return r }
func ProvideAuditor(a *auditservice.Service) Auditor         { return a }
func ProvideClock() Clock                                    { return time.Now }
