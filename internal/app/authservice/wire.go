//go:build wireinject

package authservice

import "github.com/google/wire"

// ProviderSet composes the auth application; API custody supplies the factor
// capability, signer identity, validated configuration and clock.
var ProviderSet = wire.NewSet(
	New,
	wire.Struct(new(Params), "*"),

	ProvideSettingsRepository,
	ProvideUserRepository,
	ProvideSessionRepository,
	ProvideTOTPRepository,
	ProvideManager,
)
