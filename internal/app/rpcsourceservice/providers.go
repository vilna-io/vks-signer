package rpcsourceservice

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func ProvideManager(m *postgres.Manager) Manager             { return m }
func ProvideAuthorizer(a *authservice.Service) Authorizer    { return a }
func ProvideRepository(r *postgres.RPCSourceRepo) Repository { return r }
func ProvideAuditor(a *auditservice.Service) Auditor         { return a }
func ProvideClock() Clock                                    { return time.Now }
