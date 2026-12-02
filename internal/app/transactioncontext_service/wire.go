//go:build wireinject

package transactioncontext_service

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
