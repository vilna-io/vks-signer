//go:build wireinject

package transactionservice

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

// AnnouncementsProviderSet is the signer process's half: the intent ingress
// and the two account reads it stands on, over the public half of the signer's
// identity.
var AnnouncementsProviderSet = wire.NewSet(
	NewAnnouncements,
	wire.Struct(new(AnnouncementsParams), "*"),

	ProvideManager,
	ProvideAuditAppender,
	ProvideAnnouncementAccounts,
	ProvideAnnouncementRepository,
	ProvideAttemptRepository,
	ProvideAnnouncementIdentity,
)
