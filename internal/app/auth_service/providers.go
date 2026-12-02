package auth_service

import (
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var _ Manager = (*postgres.Manager)(nil)

func ProvideRepository(repo *postgres.AuthRepo) auth.Repository { return repo }
func ProvideManager(manager *postgres.Manager) Manager          { return manager }
