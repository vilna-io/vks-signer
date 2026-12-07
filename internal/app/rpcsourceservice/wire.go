//go:build wireinject

package rpcsourceservice

import "github.com/google/wire"

var ProviderSet = wire.NewSet(
	New,
	wire.Struct(new(Params), "*"),

	ProvideManager,
	ProvideAuthorizer,
	ProvideRepository,
	ProvideAuditor,
)
