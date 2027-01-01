//go:build wireinject

package announcementresponder

import "github.com/google/wire"

// ProviderSet is this package's contribution to the signer binary's
// composition root: every port this package declares, bound to the application
// service or adapter that satisfies it, plus the worker and the relay registry
// assembled over them.
//
// NewRelay is in the set rather than behind a provide-function because it IS
// the constructor: one registry for the whole process, so the envelopes a
// running computation still holds outlive the session that was carrying them.
// NewVaultPlane is there for the same reason: one plane for the process, which
// each session publishes itself to.
//
// AttemptExecution and the chain set are not in it. Both are statements about
// what this build links — a native MPC backend and the chain families it
// serves — so the composition root supplies them.
var ProviderSet = wire.NewSet(
	ProvideVaults,
	ProvideVaultVersions,
	ProvideLineageRequester,
	ProvideConflictReporter,
	ProvideVersionReader,
	ProvideAccounts,
	ProvideTransfers,
	ProvideEvidence,
	ProvideEnvelopes,
	ProvideIdentity,

	ProvideVaultPlaneStore,

	NewRelay,
	NewVaultPlane,
	wire.Struct(new(Dependencies), "*"),
	New,
)
