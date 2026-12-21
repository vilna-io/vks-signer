//go:build wireinject

package handlers

import "github.com/google/wire"

// ProviderSet binds every application service into the port THIS package
// declares and assembles the handler from them. The server
// around it is the parent package's set; nothing here builds one.
var ProviderSet = wire.NewSet(
	ProvideStatusService,
	ProvideHubSupportService,
	ProvideAuthService,
	ProvidePairingService,
	ProvideSettingsService,
	ProvideVaultService,
	ProvideAccountReader,
	ProvideTransactionService,
	ProvideAuditEventReader,
	ProvideRPCSourceService,
	ProvideTransactionContextService,

	wire.Struct(new(Dependencies), "*"),
	New,
)
