package hubsupportservice

import (
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func ProvideManager(m *postgres.Manager) Manager              { return m }
func ProvideAuthorizer(a *authservice.Service) Authorizer     { return a }
func ProvideRepository(r *postgres.HubSupportRepo) Repository { return r }
