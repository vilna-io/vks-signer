package settings_service

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var _ SettingsRepository = (*postgres.SettingsRepo)(nil)

// ProvideSettingsRepository adapts the storage implementation to the port this
// service declares. The port is named for the row rather than bare Repository
// so a reader holding both it and a *settings.Settings never has to work out
// which one a bare "settings" is.
func ProvideSettingsRepository(repo *postgres.SettingsRepo) SettingsRepository { return repo }

// ProvideClock is the wall clock in production. Tests hand the service their
// own so a timestamp is a decision rather than a sleep.
func ProvideClock() Clock { return time.Now }

var _ Manager = (*postgres.Manager)(nil)

func ProvideManager(manager *postgres.Manager) Manager { return manager }

var _ Authorizer = (*auth_service.Service)(nil)

func ProvideAuthorizer(service *auth_service.Service) Authorizer { return service }
