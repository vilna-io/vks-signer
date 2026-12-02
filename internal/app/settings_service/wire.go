//go:build wireinject

package settings_service

import "github.com/google/wire"

// ProviderSet is this package's contribution to the API process's composition
// root; the signer process never writes these columns
// and composes nothing from here.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(
	ProvideAuthorizer,
	New,
	NewRespMapper,

	ProvideSettingsRepository,
	ProvideClock,
	ProvideManager,
)
