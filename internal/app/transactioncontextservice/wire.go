//go:build wireinject

package transactioncontextservice

import "github.com/google/wire"

var ProviderSet = wire.NewSet(
	New,
	ProvideManager,
	ProvideAuthorizer,
	ProvideTransactions,
	ProvideSources,
	ProvideLookup,
	ProvideClock,
)
