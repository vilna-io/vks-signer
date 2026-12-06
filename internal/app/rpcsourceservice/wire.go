//go:build wireinject

package rpcsourceservice

import "github.com/google/wire"

var ProviderSet = wire.NewSet(New, ProvideManager, ProvideAuthorizer, ProvideRepository, ProvideAuditor, ProvideClock)
