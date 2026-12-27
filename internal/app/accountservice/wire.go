//go:build wireinject

package accountservice

import "github.com/google/wire"

// sharedSeams are the two both halves of this package stand on: the
// transaction boundary and the append-only chain. It is unexported because no
// composition root wants it alone, and because a set included twice in one
// build is a duplicate binding rather than a shared one.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var sharedSeams = wire.NewSet(
	ProvideManager,
	ProvideAuditAppender,
)

// ceremonySeams are the ceremony half's own bindings, without the shared two
// above, so the two sets that need it can each add those exactly once.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ceremonySeams = wire.NewSet(
	NewCeremonies,
	wire.Struct(new(CeremoniesParams), "*"),

	ProvideAccounts,
	ProvideEpochs,
	ProvideAttempts,
	ProvideSelfTestLoss,
	ProvideSigningLeftBehind,
	ProvideMaterials,
	ProvideCertificates,
	ProvideAcceptances,
	ProvideVaultLocker,
	ProvideOutermostManager,
	ProvideCertificateIdentity,
)

// lifecycleSeams are the account lifecycle's own bindings. BackendDescriptors
// is not in it — which suites a process admits is that process's own fact, so
// its composition root binds it.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var lifecycleSeams = wire.NewSet(
	NewLifecycle,
	wire.Struct(new(LifecycleParams), "*"),

	ProvideAccountRepository,
	ProvideCloseMaterials,
	ProvideCloseEpochs,
	ProvideVersionReader,
	ProvideSettingsReader,
)

// ProviderSet is the manager-facing read service of the API process.
var ProviderSet = wire.NewSet(
	ProvideAuthorizer,
	ProvideManager,
	ProvideAccountReader,

	New,
	NewRespMapper,
)

// CeremoniesProviderSet is the signer process's half alone: the ceremony
// writes a Hub control announcement commits. It is a set of its own because
// the startup reconciliation composes exactly this much and no more — no
// crypto backend, no settings singleton, no vault.
var CeremoniesProviderSet = wire.NewSet(sharedSeams, ceremonySeams)

// AdmissionsProviderSet composes the lifecycle and the ceremonies with the
// admission door between them, which is what makes an account-manifest
// announcement one transaction rather than two: the account, its first epoch
// and the Hub's attempt over them commit together or not at all.
var AdmissionsProviderSet = wire.NewSet(
	sharedSeams,
	lifecycleSeams,
	ceremonySeams,

	ProvideAdmission,
	NewAdmissions,
)
