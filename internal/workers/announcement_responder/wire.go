//go:build wireinject

package announcement_responder

import "github.com/google/wire"

// ProviderSet is this package's contribution to the signer binary's
// composition root: every port this package declares, bound to the application
// service or adapter that satisfies it, plus the worker and the relay registry
// assembled over them.
//
// NewRelay is in the set rather than behind a provide-function because it IS
// the constructor: one registry for the whole process, so the envelopes a
// running computation still holds outlive the session that was carrying them.
//
// The two decision-identity bindings are in it because they are this
// PROCESS's statement about the two application services it drives: their
// manager-decision halves belong to the API process, and this one binds them
// to a value that refuses (identity.go).
//
// AttemptExecution and the chain set are not in it. Both are statements about
// what this build links — a native MPC backend and the chain families it
// serves — so the composition root supplies them.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(
	ProvideVaultDecisionIdentity,
	ProvideTransactionDecisionIdentity,

	ProvideVaults,
	ProvideAcceptedVaults,
	ProvideAccounts,
	ProvideAdmissions,
	ProvideCeremonies,
	ProvideTransactions,
	ProvideCloser,
	ProvideEvidence,
	ProvideEnvelopes,
	ProvideAdoptedAttempts,
	ProvideClock,

	NewRelay,
	wire.Struct(new(Dependencies), "*"),
	New,
)
