//go:build wireinject

package pairing_service

import "github.com/google/wire"

// ProviderSet is this package's contribution to the API process's composition
// root. The Attempt holder is not in it: its token is zeroized on process
// exit, which is a lifetime the graph does not have, so the entrypoint builds
// it and hands it in.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(
	ProvideAuthorizer,
	New,
	NewRespMapper,

	ProvideHubPairingRepository,
	ProvideManager,
	ProvideIdentity,
	ProvideEnrollment,
	ProvideAuditAppender,
	ProvideAttemptTTL,
	ProvideClock,
)
