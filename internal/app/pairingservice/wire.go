//go:build wireinject

package pairingservice

import "github.com/google/wire"

// ProviderSet is this package's contribution to the API process's composition
// root. The Attempt holder is not in it: its token is zeroized on process
// exit, which is a lifetime the graph does not have, so the entrypoint builds
// it and hands it in.
var ProviderSet = wire.NewSet(
	ProvideAuthorizer,
	New,
	wire.Struct(new(Params), "*"),
	NewRespMapper,

	ProvideHubPairingRepository,
	ProvideManager,
	ProvideIdentity,
	ProvideEnrollment,
	ProvideAuditAppender,
	ProvideHumanAuditAppender,
	ProvideAttemptTTL,
	ProvideSignerRow,
)
