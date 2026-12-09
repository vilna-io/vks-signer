//go:build wireinject

package statusservice

import "github.com/google/wire"

// ProviderSet is this package's contribution to the API process's composition
// root. The lifecycle and the clock are the process's own and arrive from the
// entrypoint, which also states how the status reads pairing and the names: it
// is the one place that knows both services.
var ProviderSet = wire.NewSet(
	New,
	wire.Struct(new(Params), "*"),

	ProvideIdentityReader,
)
