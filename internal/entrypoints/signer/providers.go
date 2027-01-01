package signer

import (
	"time"

	"github.com/gokern/watchdog"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/chain/solana"
	"github.com/vilna-io/vks-core/chain/tron"
	"github.com/vilna-io/vks-core/protocol"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubclient"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubsupport"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	transportexpirysweep "github.com/vilna-io/vks-signer/internal/transport/expirysweep"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
	workersexpirysweep "github.com/vilna-io/vks-signer/internal/workers/expirysweep"
)

// ProvideHandle adapts the pool to the repository handle. The pool itself is
// opened and closed by the entrypoint, which is why nothing in the graph below
// ever sees it.
func ProvideHandle(pool *pgxpool.Pool) postgres.Handle {
	return postgres.NewHandle(pool)
}

// ProvideBackend builds the one cb-mpc adapter this process runs on. It holds
// no state, so one value serves every ceremony (its own doc comment).
func ProvideBackend() *cbmpc.Backend { return cbmpc.New() }

// ProvideChainSet is this process's statement of which chain families it
// serves, and the ONLY place the families are named: certificate check 7,
// attempt execution and the describe step all resolve through this one set.
//
// It is a literal rather than a registration so membership is something the
// reader of the composition root sees, and the exhaustive linter holds it
// against the whole family vocabulary — a family this build serves but forgot
// to put here is a red lint, not a nil panic at request height. Solana is the
// one declared family this build serves as the stub: it refuses every format
// and every chain id explicitly, which reads better in logs than a missing
// key, and graph_test pins the composition.
func ProvideChainSet() chain.Set {
	return chain.Set{
		protocol.FamilyEVM:     evm.Family{},
		protocol.FamilyTron:    tron.Family{},
		protocol.FamilyBitcoin: bitcoin.Family{},
		protocol.FamilySolana:  solana.Family{},
	}
}

// The descriptor list crosses two vocabularies on its way from the crypto
// adapter to its readers, and both crossings live in this package because a
// composition root is the one place an infrastructure type and an application
// port are allowed to meet — descriptors.go carries them.
//
// What must never exist is a second source of truth. These values are what
// an account manifest's protocol block declares, which the manifest hash
// every attestation of the account carries covers, and they are compared
// against the manifest at convergence, so every reader sees the ONE list the
// backend owns, and the graph tests pin the two projections against the same
// linked values.

// ProvideAccountDescriptors hands the admission gate the backend's own
// descriptor list: the adapter satisfies the exported
// accountservice.BackendDescriptors port directly, so this provider is a
// binder and nothing more. One mpc.Descriptor exists, and the admission gate
// reads the same values the hello reports.
func ProvideAccountDescriptors(backend *cbmpc.Backend) accountservice.BackendDescriptors {
	return backend
}

// ProvideTransferDescriptors hands the admission of change runs the suites
// the backend runs, as ProvideAccountDescriptors hands them to the admission
// of key generations.
func ProvideTransferDescriptors(backend *cbmpc.Backend) transferservice.Descriptors {
	return backend
}

// ProvideTransferShareReader hands the switch of an account to a later
// certificate what opens the share it switches to and reads it: the
// account-share custody and the library an attempt opens and reads a share
// with.
func ProvideTransferShareReader(
	custody mpcattempt.MaterialCustody, backend mpcattempt.MPC,
) transferservice.ShareReader {
	return mpcattempt.NewShareReader(custody, backend)
}

// ProvideDialer builds the one outbound Hub adapter. It is the only place in
// this process that knows the relay speaks gRPC.
//
// The descriptor list travels with it because the hello reports it and
// nothing else does: the crypto adapter names every MPC backend this build
// runs, the Hub stores the most recent report per signer, and a signer that
// reported none cannot be placed in a vault at all.
func ProvideDialer(
	cfg config.HubSessionConfig,
	backend *cbmpc.Backend,
	transport credentials.TransportCredentials,
) announcementresponder.Dialer {
	return NewHubDialer(hubclient.NewWithTransport(cfg.DialTimeout, descriptorsForPairing(backend), transport))
}

// ProvidePolicySource builds the adapter that fetches the Hub's signed support
// policy, over the same process transport as the session.
func ProvidePolicySource(transport credentials.TransportCredentials) announcementresponder.PolicySource {
	return hubsupport.NewWithTransport(transport)
}

// ProvideSupervisorConfig builds the runtime's bounds: the tunable ones from
// the process environment, the normative ones from the runtime itself.
//
// The three the architecture fixes -- the one-second unpaired poll, the
// control queue capacity of 64 and the control concurrency of 2 -- are read
// from transport/announcementresponder's own constants and cannot be reached from any
// environment variable. That is the whole difference between a bound an
// operator may tune and a protocol constant an operator may break: a signer
// polling once a minute is slow, but a signer with one control strand or a
// queue of one is a signer that behaves differently on the wire.
func ProvideSupervisorConfig(cfg config.HubSessionConfig) announcementresponder.Config {
	runtime := announcementresponder.NormativeConfig()

	runtime.HandshakeTimeout = cfg.HandshakeTimeout
	runtime.HeartbeatInterval = cfg.HeartbeatInterval
	runtime.HeartbeatTimeout = cfg.HeartbeatTimeout
	runtime.BackoffInitial = cfg.BackoffInitial
	runtime.BackoffMax = cfg.BackoffMax
	runtime.HubRefusedRetry = cfg.RefusedRetry
	runtime.HubPolicyMinInterval = cfg.PolicyMinInterval
	runtime.MPCQueueCapacity = cfg.MPCQueueCapacity
	runtime.DrainTimeout = cfg.DrainTimeout

	return runtime
}

// ProvideAttemptBindings hands the native executor the reads an adopted
// attempt runs under — the account it belongs to, the vault version that
// authorised that account, the sealed share of its epoch, and what decides
// whether this signer may take part in a session of the vault at all. The
// adapter carrying them is attemptBindings in bindings.go, a normal file the
// arch linter can read.
func ProvideAttemptBindings(
	accounts *postgres.AccountRepo,
	versions *postgres.VaultVersionRepo,
	materials *postgres.KeyShareRepo,
) mpcattempt.Bindings {
	return attemptBindings{accounts: accounts, versions: versions, materials: materials}
}

// ProvideMaterialCustody and ProvideAttestor split the signer custodian into
// the two capabilities an attempt needs: the account-share surface, and the
// two attestation signatures. Neither can reach the other's keys.

func ProvideMaterialCustody(custodian *keyprotector.SignerCustodian) mpcattempt.MaterialCustody {
	return custodian.Material()
}

func ProvideAttestor(custodian *keyprotector.SignerCustodian) mpcattempt.Attestor { return custodian }

// ProvideMPCBackend hands the cb-mpc adapter to the native executor.
func ProvideMPCBackend(backend *cbmpc.Backend) mpcattempt.MPC { return NewMPCBackend(backend) }

// ProvideNativeAttempts hands the runtime's own registry of live attempts to
// the adapter that computes them. The registry outlives every session; the
// adapter borrows it for the length of one attempt.
func ProvideNativeAttempts(relay *workersannouncementresponder.Relay) mpcattempt.Attempts {
	return NewNativeAttempts(relay)
}

// ProvideClock hands the process's one UTC clock to every service and worker of the graph.
func ProvideClock() func() time.Time { return bootstrap.Clock }

// ProvideAttemptExecution composes the native half of an adopted attempt: the
// cb-mpc job and the relay traffic it needs. The worker around it owns every
// attempt's identity, persistence and answer.
func ProvideAttemptExecution(
	backend mpcattempt.MPC,
	attempts mpcattempt.Attempts,
	bindings mpcattempt.Bindings,
	custody mpcattempt.MaterialCustody,
	attestor mpcattempt.Attestor,
	chains chain.Set,
	now func() time.Time,
) workersannouncementresponder.AttemptExecution {
	return mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  backend,
		Attempts: attempts,
		Bindings: bindings,
		Custody:  custody,
		Identity: attestor,
		Chains:   chains,
		Now:      now,
	})
}

// ProvideAdmissions binds the account admission to the announcement
// responder's port.
func ProvideAdmissions(admissions *accountservice.Admissions) workersannouncementresponder.Admissions {
	return admissionsAdapter{admissions: admissions}
}

// ProvideCeremonies binds the ceremony service to the announcement
// responder's port.
func ProvideCeremonies(ceremonies *accountservice.Ceremonies) workersannouncementresponder.Ceremonies {
	return ceremoniesAdapter{Ceremonies: ceremonies}
}

// ProvideCloser narrows the account service to the one method the control
// plane may call on the Hub's word: the terminal statement about an account.
func ProvideCloser(lifecycle *accountservice.Lifecycle) workersannouncementresponder.Closer {
	return closerAdapter{service: lifecycle}
}

// ProvideTransactions binds the transaction announcements to the announcement
// responder's port.
func ProvideTransactions(announcements *transactionservice.Announcements) workersannouncementresponder.Transactions {
	return transactionsAdapter{Announcements: announcements}
}

// ProvideExpiryTransactions and ProvideExpiryVaults bind each repository to
// the sweep's port for its own kind.
func ProvideExpiryTransactions(repo *postgres.TransactionRepo) workersexpirysweep.TransactionStore {
	return repo
}

func ProvideExpiryVaults(repo *postgres.VaultRepo) workersexpirysweep.VaultStore { return repo }

// ProvideExpiryVersions binds the node's own rejections to the sweep's port
// for the invitations to later versions: at their deadline it rejects them
// within its budget, or marks them expired.
func ProvideExpiryVersions(rejections *vaultservice.OwnRejections) workersexpirysweep.VersionStore {
	return rejections
}

// ProvideExpirySweeper hands the worker its three stores and the bounds an
// operator set.
func ProvideExpirySweeper(
	transactions workersexpirysweep.TransactionStore,
	vaults workersexpirysweep.VaultStore,
	versions workersexpirysweep.VersionStore,
	cfg config.ExpirySweepConfig,
	now func() time.Time,
	track *watchdog.Track,
) *workersexpirysweep.Sweeper {
	return workersexpirysweep.New(transactions, vaults, versions, now, cfg.BatchSize, cfg.Timeout, track)
}

// ProvideExpirySweepLoop drives the sweeper at the configured cadence.
func ProvideExpirySweepLoop(
	sweeper *workersexpirysweep.Sweeper, cfg config.ExpirySweepConfig,
) *transportexpirysweep.Loop {
	return transportexpirysweep.NewLoop(sweeper, cfg.Interval)
}

// ProvideAdoptedAttempts binds the ceremony attempts to the relay's port:
// the attempt rows it answers for when this process does not run the attempt.
func ProvideAdoptedAttempts(ceremonies *accountservice.Ceremonies) workersannouncementresponder.AdoptedAttempts {
	return ceremonies
}
