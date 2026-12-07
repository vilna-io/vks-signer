//go:build wireinject

package signer

import (
	"github.com/gokern/watchdog"
	"github.com/google/wire"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/bootstrap/responder"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

//go:generate go tool wire

// Wire assembles this process's dependency graph over the pool: every
// package's own ProviderSet, plus the providers only this composition root can
// supply — the pool handle, the crypto backend, the chain families this build
// serves, the outbound dialer and the runtime bounds.
//
// The custodian arrives as an argument rather than being built here, because
// its lifetime is the process's rather than the graph's: it is opened before
// this call and zeroized after the task group stops. The session configuration
// arrives the same way, from the environment this process already read, and
// so does the watchdog track: it has to be registered on the health
// probe and armed before this process claims readiness, both of which happen
// around this call rather than inside it.
func Wire(
	pool *pgxpool.Pool,
	custodian *keyprotector.SignerCustodian,
	session config.HubSessionConfig,
	track *watchdog.Track,
	hubTransport credentials.TransportCredentials,
) *announcementresponder.Supervisor {
	panic(wire.Build(
		postgres.ProviderSet,

		accountservice.AdmissionsProviderSet,
		auditservice.SignerProviderSet,
		transactionservice.AnnouncementsProviderSet,
		vaultservice.AnnouncementsProviderSet,

		responder.ProvideAdmissions,
		responder.ProvideCeremonies,
		responder.ProvideCloser,
		responder.ProvideTransactions,

		workersannouncementresponder.ProviderSet,
		announcementresponder.ProviderSet,

		ProvideDatabase,
		ProvideBackend,
		ProvideChainSet,
		ProvideAccountDescriptors,
		ProvideDialer,
		ProvideSupervisorConfig,

		ProvideAttemptExecution,
		ProvideAttemptBindings,
		ProvideMaterialCustody,
		ProvideAttestor,
		ProvideMPCBackend,
		ProvideNativeAttempts,
		ProvideClock,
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

		ProvideDatabase,
		ProvideClock,
	))
}
