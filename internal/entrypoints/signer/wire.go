//go:build wireinject

package signer

import (
	"github.com/gokern/watchdog"
	"github.com/google/wire"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/vilna-io/vks-core/chain"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	transportexpirysweep "github.com/vilna-io/vks-signer/internal/transport/expirysweep"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

//go:generate go tool wire

// Wire assembles this process's dependency graph over the pool: every
// package's own ProviderSet, plus the providers only this composition root can
// supply — the pool handle, the crypto backend, the outbound dialer and the
// runtime bounds.
//
// The custodian arrives as an argument rather than being built here, because
// its lifetime is the process's rather than the graph's: it is opened before
// this call and zeroized after the task group stops. The session configuration
// arrives the same way, from the environment this process already read, and
// so does the watchdog track: it has to be registered on the health
// probe and armed before this process claims readiness, both of which happen
// around this call rather than inside it. The announcement too: it is
// composed and logged once at start, before the graph exists. The chain set
// arrives beside it, and it is the one the announcement was composed from:
// the families this build announces are the families this graph serves, from
// one ProvideChainSet call rather than two. A service that refuses to be
// composed (a dependency it requires is missing) is an error of the boot.
func Wire(
	pool *pgxpool.Pool,
	custodian *keyprotector.SignerCustodian,
	session config.HubSessionConfig,
	track *watchdog.Track,
	hubTransport credentials.TransportCredentials,
	chains chain.Set,
	announcement pairing.Announcement,
) (*announcementresponder.Supervisor, error) {
	panic(wire.Build(
		postgres.ProviderSet,

		accountservice.AdmissionsProviderSet,
		auditservice.SignerProviderSet,
		transactionservice.AnnouncementsProviderSet,
		vaultservice.AnnouncementsProviderSet,
		vaultservice.VersionsProviderSet,

		ProvideAdmissions,
		ProvideCeremonies,
		ProvideCloser,
		ProvideTransactions,

		workersannouncementresponder.ProviderSet,
		announcementresponder.ProviderSet,

		ProvideHandle,
		ProvideBackend,
		ProvideAccountDescriptors,
		ProvideDialer,
		ProvidePolicySource,
		ProvideSupervisorConfig,

		ProvideAttemptExecution,
		ProvideAttemptBindings,
		ProvideTryBindings,
		ProvideMaterialCustody,
		ProvideAttestor,
		ProvideMPCBackend,
		ProvideNativeAttempts,
		ProvideClock,

		ProvideBackupLibrary,
		ProvideBackupCustody,
		ProvideBackupAccounts,
		ProvideKeysParams,
		ProvideRoundsParams,
		ProvideBackupPlaneParams,
		backupservice.NewKeys,
		backupservice.NewRounds,
		workersannouncementresponder.NewBackupPlane,

		ProvideHistoriesParams,
		transferservice.NewHistories,
		ProvideHistories,
		ProvideTransferLibrary,
		ProvideTransferCustody,
		ProvideTransfersParams,
		transferservice.NewTransfers,
		ProvideTransfers,
		ProvideRestores,
		ProvideSwitchesParams,
		transferservice.NewSwitches,
		ProvideSwitches,
		ProvideRestoreAnnounced,
		ProvideSelfTestsParams,
		ProvideSelfTestLive,
		transferservice.NewSelfTests,
		ProvideTrySelfTests,
		ProvideAdoptedAttempts,
	))
}

// WireReconciler builds only the ceremony service needed before readiness.
// The supervisor graph is assembled later; reconciliation must not create a
// second relay registry, crypto backend or repository graph.
//
// Provider sets are repeated because Wire otherwise copies a package-level
// ProviderSet reference into generated code where the build-tagged variable
// is unavailable.
func WireReconciler(
	pool *pgxpool.Pool,
	custodian *keyprotector.SignerCustodian,
) *accountservice.Ceremonies {
	panic(wire.Build(
		postgres.ProviderSet,
		auditservice.SignerProviderSet,
		accountservice.CeremoniesProviderSet,

		ProvideHandle,
		ProvideClock,
	))
}

// WireExpirySweep builds the loop that retires undecided transactions and
// invitations, transfer tries and the counts of their self-tests, whose
// window closed. It needs the
// repositories, the clock and, for the node's own rejection of a later
// version at its deadline, the custodian and the audit chain it signs, so it
// is its own injector and shares nothing with the supervisor's graph. The
// watchdog track arrives from the caller for the reason the supervisor's
// does: it is registered and armed around this call. A service that refuses
// to be composed is an error of the boot.
func WireExpirySweep(
	pool *pgxpool.Pool,
	custodian *keyprotector.SignerCustodian,
	cfg config.ExpirySweepConfig,
	track *watchdog.Track,
) (*transportexpirysweep.Loop, error) {
	panic(wire.Build(
		postgres.ProviderSet,
		auditservice.SignerProviderSet,
		vaultservice.OwnRejectionsProviderSet,
		vaultservice.ProvideChainManager,
		vaultservice.ProvideAuditAppender,

		ProvideHandle,
		ProvideClock,
		ProvideExpiryTransactions,
		ProvideExpiryVaults,
		ProvideExpiryVersions,
		ProvideExpiryTries,
		ProvideExpiryCounts,
		ProvideExpirySweeper,
		ProvideExpirySweepLoop,
	))
}
