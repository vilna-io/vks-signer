//go:build wireinject

package announcementresponder

import "github.com/google/wire"

// ProviderSet assembles the supervisor and its ports. The composition root
// supplies the dialer and operator-configurable runtime bounds.
var ProviderSet = wire.NewSet(
	ProvidePairingRepository,
	ProvideTransactionManager,
	ProvideSettingsRepository,
	ProvideSupportRepository,
	ProvideSessionIdentity,
	ProvideControlReactions,
	ProvideMPCReactions,
	ProvideSessionDrain,
	ProvideVaultSessions,

	wire.Struct(new(Dependencies), "*"),
	NewSupervisor,
)
