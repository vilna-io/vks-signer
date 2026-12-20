//go:build wireinject

package hubsupportservice

import "github.com/google/wire"

var ProviderSet = wire.NewSet(
	New,
	wire.Struct(new(Params), "*"),
	ProvideManager,
	ProvideAuthorizer,
	ProvideRepository,
)
