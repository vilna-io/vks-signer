//go:build wireinject

package vault_service

import "github.com/google/wire"

// CoreProviderSet is everything both processes compose alike. The identity is
// not in it: only the API process can sign a manager decision, and the signer
// process binds the same port to a value that refuses loudly
// (internal/workers/announcement_responder).
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var CoreProviderSet = wire.NewSet(
	New,
	NewDomainMapper,
	NewRespMapper,

	ProvideRepository,
	ProvideManager,
	ProvideAuditAppender,
	ProvideClock,
)

// ProviderSet is the manager-facing API process's graph: the core plus the
// custodian that can sign a decision.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(CoreProviderSet, ProvideIdentity)

// AnnouncementsProviderSet is the signer process's graph: the same core, plus
// the Hub-announcement ingress that is this package's other half. The identity
// comes from that process's own binder.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var AnnouncementsProviderSet = wire.NewSet(CoreProviderSet, NewAnnouncements)

var AuthenticatedProviderSet = wire.NewSet(ProvideAuthorizer,
	NewAuthenticated,
	NewDomainMapper,
	NewRespMapper,

	ProvideRepository,
	ProvideManager,
	ProvideAuditAppender,
	ProvideClock, ProvideIdentity)
