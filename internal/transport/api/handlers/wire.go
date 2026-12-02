//go:build wireinject

package handlers

import "github.com/google/wire"

// ProviderSet binds every application service into the port THIS package
// declares and assembles the handler from them. The server
// around it is the parent package's set; nothing here builds one.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(
	ProvideIdentityReader,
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
	NewHandler,
)
