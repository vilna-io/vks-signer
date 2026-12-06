package settingsservice

import (
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var _ SettingsRepository = (*postgres.SettingsRepo)(nil)

// ProvideSettingsRepository adapts the storage implementation to the port this
// service declares. The port is named for the row rather than bare Repository
// so a reader holding both it and a *settings.Settings never has to work out
// which one a bare "settings" is.
func ProvideSettingsRepository(repo *postgres.SettingsRepo) SettingsRepository { return repo }

var _ Manager = (*postgres.Manager)(nil)

func ProvideManager(manager *postgres.Manager) Manager { return manager }

var _ Authorizer = (*authservice.Service)(nil)

func ProvideAuthorizer(service *authservice.Service) Authorizer { return service }
