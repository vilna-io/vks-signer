//go:build wireinject

package auth_service

import "github.com/google/wire"

// ProviderSet composes the auth application; API custody supplies the factor
// capability, signer identity, validated configuration and clock.
var ProviderSet = wire.NewSet(New, ProvideRepository, ProvideManager)
