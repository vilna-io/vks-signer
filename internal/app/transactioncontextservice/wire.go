//go:build wireinject

package transactioncontextservice

import "github.com/google/wire"

var ProviderSet = wire.NewSet(
	New,
	wire.Struct(new(Params), "*"),
	ProvideManager,
	ProvideAuthorizer,
	ProvideTransactions,
	ProvideSources,
	ProvideLookup,
)
