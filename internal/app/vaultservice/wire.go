//go:build wireinject

package vaultservice

import "github.com/google/wire"

// ProviderSet is the manager-facing API process's graph: the reads and the
// decision, with the custodian that can sign a decision.
var ProviderSet = wire.NewSet(
	New,
	wire.Struct(new(Params), "*"),
	NewDomainMapper,
	NewRespMapper,

	ProvideAuthorizer,
	ProvideRepository,
	ProvideManager,
	ProvideHumanAuditAppender,
	ProvideIdentity,
)

// AnnouncementsProviderSet is the signer process's graph: the Hub-announcement
// ingress that is this package's other half, over the public half of the
// signer's identity.
var AnnouncementsProviderSet = wire.NewSet(
	NewAnnouncements,

	ProvideAnnouncementRepository,
	ProvideManager,
	ProvideAuditAppender,
	ProvideAnnouncementIdentity,
)
