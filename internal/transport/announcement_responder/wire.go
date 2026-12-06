//go:build wireinject

package announcement_responder

import "github.com/google/wire"

// ProviderSet assembles the supervisor and its ports. The composition root
// supplies the dialer and operator-configurable runtime bounds.
var ProviderSet = wire.NewSet(
	ProvidePairingRepository,
	ProvideTransactionManager,
	ProvideSettingsRepository,
	ProvideSessionIdentity,
	ProvideControlReactions,
	ProvideMPCReactions,
	ProvideSessionDrain,

	wire.Struct(new(Dependencies), "*"),
	NewSupervisor,
)
