//go:build wireinject

package transaction_service

import "github.com/google/wire"

// CoreProviderSet is this package's own binders and constructor, so a
// composition root composes one set rather than repeating them.
//
// It carries the API process's decision identity, because that is the only
// process whose custodian can sign a manager decision at all; the signer
// process binds the same port to a value that refuses (internal/workers/announcement_responder).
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

// ProviderSet is the manager-facing API process's graph.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(CoreProviderSet, ProvideIdentity)

// AnnouncementsProviderSet is the signer process's half: the intent ingress
// and the two account reads it stands on. The identity comes from that
// process's own binder.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var AnnouncementsProviderSet = wire.NewSet(
	ProvideManager,
	ProvideAuditAppender,
	ProvideClock,
	ProvideAnnouncementAccounts,
	ProvideAnnouncementRepository,
	ProvideAttemptRepository,
	NewAnnouncements,
)

var AuthenticatedProviderSet = wire.NewSet(ProvideAuthorizer,
	NewAuthenticated,
	NewDomainMapper,
	NewRespMapper,

	ProvideRepository,
	ProvideManager,
	ProvideAuditAppender,
	ProvideClock, ProvideIdentity)
