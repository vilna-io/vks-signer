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
	ProvideInvitationStore,
	ProvideVaultAccounts,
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

// VersionsProviderSet is the signer process's later versions of vaults: what
// a hub's proposals, lineages and the node's own decisions commit, and the
// chain changes. It shares the audit appender and the public half of the
// identity with AnnouncementsProviderSet, which the same graph builds; the
// conflict reporter and the lineage requester are the session plane's, bound
// by the worker package that owns it.
var VersionsProviderSet = wire.NewSet(
	NewVersions,
	wire.Struct(new(VersionsParams), "*"),
	OwnRejectionsProviderSet,

	ProvideChainManager,
	ProvideVersionStore,
	ProvideVaultRecords,
	ProvideHeldLineages,
	ProvideChainVaults,
)

// OwnRejectionsProviderSet is the signer process's own rejection of a later
// version, at its deadline or after a client stop: the one vault decision the
// node takes without its managers, signed by the signer custodian. It needs
// the chain manager and the audit appender of the graph that includes it.
var OwnRejectionsProviderSet = wire.NewSet(
	NewOwnRejections,
	wire.Struct(new(OwnRejectionsParams), "*"),

	ProvideRejectionStore,
	ProvideDeadlineStore,
	ProvideVaultLocker,
	ProvideRejectionSigner,
)
