//go:build wireinject

package postgres

import "github.com/google/wire"

// ProviderSet lists this package's constructors and nothing else:
// each takes the *Database handle and returns its own concrete
// repository. It binds no application interface — that direction belongs to
// the consumer's own providers.go, because binding it here would mean
// importing the consumer.
//
// NewDatabase is deliberately absent: it takes an unexported seam over the
// pool, so the one place that can satisfy it is the composition root that owns
// the pool's lifetime.
var ProviderSet = wire.NewSet(
	NewManager,
	NewAuthRepo,

	NewAccountRepo,
	NewAuditEventRepo,
	NewBackupRepo,
	NewCeremonyAttemptRepo,
	NewCertificateRepo,
	NewEpochRepo,
	NewHubPairingRepo,
	NewHistoryRepo,
	NewHubSupportRepo,
	NewTransferRepo,
	NewOwnShareRepo,
	NewSelfTestRepo,
	NewAcceptanceRepo,
	NewMaterialRepo,
	NewRecoveryKeyRepo,
	NewSettingsRepo,
	NewTransactionRepo,
	NewVaultRepo,
	NewVaultVersionRepo,
)
