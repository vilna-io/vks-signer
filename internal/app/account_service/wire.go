//go:build wireinject

package account_service

import "github.com/google/wire"

// sharedSeams are the three both halves of this package stand on: the
// transaction boundary, the append-only chain and the wall clock. It is
// unexported because no composition root wants it alone, and because a set
// included twice in one build is a duplicate binding rather than a shared one.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var sharedSeams = wire.NewSet(
	ProvideManager,
	ProvideAuditAppender,
	ProvideClock,
)

// ceremonySeams are the ceremony half's own bindings, without the shared three
// above, so the two sets that need it can each add those exactly once.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ceremonySeams = wire.NewSet(
	NewCeremonies,
	wire.Struct(new(CeremoniesDependencies), "*"),

	ProvideAccounts,
	ProvideEpochs,
	ProvideAttempts,
	ProvideMaterials,
	ProvideCertificates,
	ProvideCertificateIdentity,
)

// ProviderSet is the manager-facing service: the reads, the admission door and
// the Hub's terminal statement about an account. BackendDescriptors is not in
// it — which suites a process admits is that process's own fact, so its
// composition root binds it (providers.go).
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var ProviderSet = wire.NewSet(
	sharedSeams,

	New,
	NewRespMapper,
	wire.Struct(new(Dependencies), "*"),

	ProvideAccountRepository,
	ProvideCloseMaterials,
	ProvideCloseEpochs,
	ProvideVaultReader,
	ProvideSettingsReader,
)

// CeremoniesProviderSet is the signer process's half alone: the ceremony
// writes a Hub control announcement commits. It is a set of its own because
// the startup reconciliation composes exactly this much and no more — no
// crypto backend, no settings singleton, no vault.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var CeremoniesProviderSet = wire.NewSet(sharedSeams, ceremonySeams)

// AdmissionsProviderSet composes both halves with the admission door between
// them, which is what makes an account-manifest announcement one transaction
// rather than two: the account, its first epoch and the Hub's attempt over
// them commit together or not at all.
//
//nolint:gochecknoglobals // wire resolves provider sets from package-level values.
var AdmissionsProviderSet = wire.NewSet(
	ProviderSet,
	ceremonySeams,

	ProvideAdmission,
	NewAdmissions,
)

var AuthenticatedProviderSet = wire.NewSet(ProvideAuthorizer,
	sharedSeams,

	NewAuthenticated,
	NewRespMapper,
	wire.Struct(new(Dependencies), "*"),

	ProvideAccountRepository,
	ProvideCloseMaterials,
	ProvideCloseEpochs,
	ProvideVaultReader,
	ProvideSettingsReader)
