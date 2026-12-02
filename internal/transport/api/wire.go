//go:build wireinject

package api

import (
	"github.com/google/wire"

	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
)

// ProviderSet is this package's contribution to the API binary's composition
// root: the handlers' own set, and the server built around
// what it assembles. The entrypoint combines this with the application
// services' own sets; nothing here assembles that graph itself.
//
// The two chain bounds and the lifecycle are not in it: both come from this
// process's configuration and its own shutdown path, which transport reads as
// plain typed values rather than by importing internal/config

//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(
	handlers.ProviderSet,
	NewServer,
)
