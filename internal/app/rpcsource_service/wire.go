//go:build wireinject

package rpcsource_service

import "github.com/google/wire"

var ProviderSet = wire.NewSet(New, ProvideManager, ProvideAuthorizer, ProvideRepository, ProvideAuditor, ProvideClock)
