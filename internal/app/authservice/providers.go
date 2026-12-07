package authservice

import "github.com/vilna-io/vks-signer/internal/infrastructure/postgres"

var _ Manager = (*postgres.Manager)(nil)

func ProvideSettingsRepository(repo *postgres.AuthRepo) SettingsRepository { return repo }
func ProvideUserRepository(repo *postgres.AuthRepo) UserRepository         { return repo }
func ProvideSessionRepository(repo *postgres.AuthRepo) SessionRepository   { return repo }
func ProvideTOTPRepository(repo *postgres.AuthRepo) TOTPRepository         { return repo }
func ProvideManager(manager *postgres.Manager) Manager                     { return manager }
