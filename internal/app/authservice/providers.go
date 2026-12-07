package authservice

import "github.com/vilna-io/vks-signer/internal/infrastructure/postgres"

var _ Manager = (*postgres.Manager)(nil)

func ProvideRepository(repo *postgres.AuthRepo) Repository { return repo }
func ProvideManager(manager *postgres.Manager) Manager     { return manager }
