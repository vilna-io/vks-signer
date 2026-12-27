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
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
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
	runtime.BackupQueueCapacity = cfg.BackupQueueCapacity
	runtime.BackupKeyPassInterval = cfg.BackupKeyPassInterval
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
	materials *postgres.MaterialRepo,
) mpcattempt.Bindings {
	return attemptBindings{accounts: accounts, versions: versions, materials: materials}
}

// ProvideTryBindings hands the native executor the reads the self-test of a
// transfer try runs under: the try a self-test belongs to and the share the
// node restored for it. The adapter carrying them is tryBindings in
// bindings.go.
func ProvideTryBindings(selfTests *postgres.SelfTestRepo, tries *postgres.TransferRepo) mpcattempt.TryBindings {
	return tryBindings{selfTests: selfTests, tries: tries}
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
	tries mpcattempt.TryBindings,
	custody mpcattempt.MaterialCustody,
	attestor mpcattempt.Attestor,
	chains chain.Set,
	now func() time.Time,
) workersannouncementresponder.AttemptExecution {
	return mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  backend,
		Attempts: attempts,
		Bindings: bindings,
		Tries:    tries,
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

// ProvideExpiryTries binds the transfer tries to the sweep's port for the
// tries whose manifest window ended.
func ProvideExpiryTries(repo *postgres.TransferRepo) workersexpirysweep.TryStore { return repo }

// ProvideExpiryCounts binds the self-test counts to the sweep's port for the
// counts whose window ended.
func ProvideExpiryCounts(repo *postgres.SelfTestRepo) workersexpirysweep.CountStore { return repo }

// ProvideExpirySweeper hands the worker its five stores and the bounds an
// operator set.
func ProvideExpirySweeper(
	transactions workersexpirysweep.TransactionStore,
	vaults workersexpirysweep.VaultStore,
	versions workersexpirysweep.VersionStore,
	tries workersexpirysweep.TryStore,
	counts workersexpirysweep.CountStore,
	cfg config.ExpirySweepConfig,
	now func() time.Time,
	track *watchdog.Track,
) *workersexpirysweep.Sweeper {
	return workersexpirysweep.New(
		transactions, vaults, versions, tries, counts, now, cfg.BatchSize, cfg.Timeout, track,
	)
}

// ProvideExpirySweepLoop drives the sweeper at the configured cadence.
func ProvideExpirySweepLoop(
	sweeper *workersexpirysweep.Sweeper, cfg config.ExpirySweepConfig,
) *transportexpirysweep.Loop {
	return transportexpirysweep.NewLoop(sweeper, cfg.Interval)
}

// The share backups. Everything that touches a share or a recovery private
// key runs in this process, on the graph's one backend: the recovery keys
// and the backup rounds reach the library through ProvideBackupLibrary
// alone, so their calls take the same process-wide gate as the ceremonies'.

// ProvideBackupLibrary hands the share backups the graph's one cb-mpc
// backend.
func ProvideBackupLibrary(backend *cbmpc.Backend) backupservice.Library { return backend }

// ProvideBackupCustody splits the signer custodian into the two capabilities
// share backups need: sealing recovery private keys and opening shares.
func ProvideBackupCustody(custodian *keyprotector.SignerCustodian) backupservice.Custody {
	return backupCustody{recovery: custodian.Recovery(), material: custodian.Material()}
}

// ProvideBackupAccounts presents the account, share and certificate
// repositories as the backup rounds' account reader.
func ProvideBackupAccounts(
	accounts *postgres.AccountRepo, materials *postgres.MaterialRepo, certificates *postgres.CertificateRepo,
) backupservice.AccountReader {
	return backupAccounts{accounts: accounts, materials: materials, certificates: certificates}
}

// ProvideKeysParams composes the recovery keys' dependencies.
func ProvideKeysParams(
	manager *postgres.Manager,
	vaults *postgres.VaultRepo,
	versions *postgres.VaultVersionRepo,
	keys *postgres.RecoveryKeyRepo,
	library backupservice.Library,
	custody backupservice.Custody,
	custodian *keyprotector.SignerCustodian,
	auditChain *auditservice.Chain,
	now func() time.Time,
) backupservice.KeysParams {
	return backupservice.KeysParams{
		Manager: manager, Vaults: vaults, Versions: versions, Keys: keys, Library: library,
		Custody: custody, Signer: custodian, Auditor: auditChain, Now: now,
	}
}

// ProvideRoundsParams composes the backup rounds' dependencies: the backup
// repository in its four roles, the switch of an account to a final
// certificate, which a round start's later certificate is taken through,
// and the chain set this process serves, which a holder without the account
// verifies the frame's certificate under.
func ProvideRoundsParams(
	manager *postgres.Manager,
	vaults *postgres.VaultRepo,
	versions *postgres.VaultVersionRepo,
	keys *postgres.RecoveryKeyRepo,
	backups *postgres.BackupRepo,
	accounts backupservice.AccountReader,
	library backupservice.Library,
	custody backupservice.Custody,
	custodian *keyprotector.SignerCustodian,
	auditChain *auditservice.Chain,
	switches *transferservice.Switches,
	chains chain.Set,
	now func() time.Time,
) backupservice.RoundsParams {
	return backupservice.RoundsParams{
		Manager: manager, Vaults: vaults, Versions: versions, Keys: keys,
		Backups: backups, Copies: backups, Results: backups, Inventory: backups, Accounts: accounts,
		Library: library, Custody: custody, Signer: custodian, Auditor: auditChain, Switches: switches,
		Chains: chains, Now: now,
	}
}

// ProvideBackupPlaneParams composes the backup plane over the recovery keys,
// the backup rounds, the transfers the hub's aborts of tries reach and the
// restores the frames of restores of seats reach, with the process clock the
// budgets of restore requests, restore bundles and inventory requests run
// on. The plane takes part in share backups because the hello announces
// them (announcedCapabilities); an announcement without the capability
// leaves it silent, and one without share restore leaves the try aborts and
// the restore frames unhandled. Both switches are read from the
// announcement itself, the one source the hello is signed from.
func ProvideBackupPlaneParams(
	rounds *backupservice.Rounds,
	keys *backupservice.Keys,
	transfers workersannouncementresponder.Transfers,
	restores workersannouncementresponder.Restores,
	announcement pairing.Announcement,
	now func() time.Time,
) workersannouncementresponder.BackupPlaneParams {
	return workersannouncementresponder.BackupPlaneParams{
		Announced: announcement.AnnouncesShareBackups(), Restore: ProvideRestoreAnnounced(announcement),
		Rounds: rounds, Keys: keys, Transfers: transfers, Restores: restores, Now: now,
	}
}

// Transfers of accounts to this node. The history of an account the node
// holds no state of is kept from the control plane's certificates, under the
// chain set this process serves, and only while the build announces share
// restore.

// ProvideHistoriesParams composes the history's dependencies.
func ProvideHistoriesParams(
	manager *postgres.Manager,
	vaults *postgres.VaultRepo,
	versions *postgres.VaultVersionRepo,
	histories *postgres.HistoryRepo,
	custodian *keyprotector.SignerCustodian,
	chains chain.Set,
	now func() time.Time,
) transferservice.HistoriesParams {
	return transferservice.HistoriesParams{
		Manager: manager, Vaults: vaults, Versions: versions, Histories: histories,
		Signer: custodian, Chains: chains, Now: now,
	}
}

// ProvideHistories binds the history to the announcement responder's port.
func ProvideHistories(histories *transferservice.Histories) workersannouncementresponder.Histories {
	return histories
}

// ProvideTransferLibrary hands the transfers the graph's one cb-mpc backend,
// so a restore's library calls take the same process-wide gate as every
// other. It is one of the two places that may hand the decrypting calls to
// the transfer service (mise run lint:decrypt).
func ProvideTransferLibrary(backend *cbmpc.Backend) transferservice.Library { return backend }

// ProvideTransferCustody hands the transfers the signer custodian's restore
// capability itself: it carries every method the port names, so nothing is
// wrapped or forwarded. It is the other place that may hand a decrypting call
// to the transfer service (mise run lint:decrypt).
func ProvideTransferCustody(custodian *keyprotector.SignerCustodian) transferservice.Custody {
	return custodian.Restore()
}

// ProvideTransfersParams composes the transfer admission's and the issuer's
// dependencies: the history it starts a transfer of an account without state
// from, the acceptances it reads each account's mark from, the tries and
// answers it stores, the shares a kept holder reads its own public share from
// and the cache it keeps it in, the backup copies and recovery keys an
// issuer's part is made from, the library and the custodian that decrypt and
// seal it, the settings it counts accounts against, the audit chain a try
// refused at the account limit and a part issued are recorded on, and the
// identity and chain families a successor's draft is accepted with.
func ProvideTransfersParams(
	manager *postgres.Manager,
	vaults *postgres.VaultRepo,
	versions *postgres.VaultVersionRepo,
	accounts *postgres.AccountRepo,
	materials *postgres.MaterialRepo,
	certificates *postgres.CertificateRepo,
	acceptances *postgres.AcceptanceRepo,
	histories *postgres.HistoryRepo,
	recorder *transferservice.Histories,
	tries *postgres.TransferRepo,
	shares *postgres.OwnShareRepo,
	backups *postgres.BackupRepo,
	keys *postgres.RecoveryKeyRepo,
	library transferservice.Library,
	custody transferservice.Custody,
	settings *postgres.SettingsRepo,
	auditChain *auditservice.Chain,
	audits *postgres.AuditEventRepo,
	custodian *keyprotector.SignerCustodian,
	chains chain.Set,
	now func() time.Time,
) transferservice.TransfersParams {
	return transferservice.TransfersParams{
		Manager: manager, Vaults: vaults, Versions: versions, Accounts: accounts, Materials: materials,
		Certificates: certificates, Acceptances: acceptances, Histories: histories, Recorder: recorder,
		Tries: tries, OwnShares: shares,
		Restores: tries, Copies: backups, Keys: keys,
		Library: library, Custody: custody, Settings: settings, Auditor: auditChain, Audits: audits,
		Signer: custodian, Chains: chains, Now: now,
	}
}

// ProvideTransfers binds the transfer admission to the announcement
// responder's port.
func ProvideTransfers(transfers *transferservice.Transfers) workersannouncementresponder.Transfers {
	return transfersAdapter{transfers: transfers}
}

// ProvideSwitchesParams composes the switch of an account to a final
// certificate that continues it: the vault and the history it judges the
// certificate under, the rows of the account's state it retires and writes,
// the acceptances whose mark it judges, the try, the attested share and the
// own public share cache it reads and clears, the transactions of the
// previous state it closes, the settings it locks before it inserts an
// account row, the library and the custodian that read, open and seal the
// share it carries, the audit chain the switch is recorded on, and the
// identity and chain families the certificate is verified with.
func ProvideSwitchesParams(
	manager *postgres.Manager,
	vaults *postgres.VaultRepo,
	versions *postgres.VaultVersionRepo,
	accounts *postgres.AccountRepo,
	epochs *postgres.EpochRepo,
	materials *postgres.MaterialRepo,
	certificates *postgres.CertificateRepo,
	acceptances *postgres.AcceptanceRepo,
	histories *postgres.HistoryRepo,
	recorder *transferservice.Histories,
	tries *postgres.TransferRepo,
	shares *postgres.OwnShareRepo,
	transactions *postgres.TransactionRepo,
	settings *postgres.SettingsRepo,
	library transferservice.Library,
	custody transferservice.Custody,
	auditChain *auditservice.Chain,
	custodian *keyprotector.SignerCustodian,
	chains chain.Set,
	now func() time.Time,
) transferservice.SwitchesParams {
	return transferservice.SwitchesParams{
		Manager: manager, Vaults: vaults, Versions: versions, Accounts: accounts, Epochs: epochs,
		Materials: materials, Certificates: certificates, Acceptances: acceptances, Histories: histories,
		Recorder: recorder, Tries: tries, Restores: tries, OwnShares: shares, Transactions: transactions,
		Settings: settings, Library: library, Custody: custody, Auditor: auditChain, Signer: custodian,
		Chains: chains, Now: now,
	}
}

// ProvideSwitches binds the switch to the announcement responder's port.
func ProvideSwitches(switches *transferservice.Switches) workersannouncementresponder.Switches {
	return switches
}

// ProvideRestores binds the issuer and the restorer to the backup plane's
// port, through the same adapter as the admission.
func ProvideRestores(transfers *transferservice.Transfers) workersannouncementresponder.Restores {
	return transfersAdapter{transfers: transfers}
}

// ProvideSelfTestsParams composes the self-tests of transfer tries: the try
// and the vault they run under, the kept holder's base and the new holder's
// restored share they sign with, the self-tests and their count, the ceremony
// attempts whose ids a self-test never takes, and the attempts this process
// runs, which a live self-test is never expired under.
func ProvideSelfTestsParams(
	manager *postgres.Manager,
	vaults *postgres.VaultRepo,
	versions *postgres.VaultVersionRepo,
	accounts *postgres.AccountRepo,
	materials *postgres.MaterialRepo,
	certificates *postgres.CertificateRepo,
	histories *postgres.HistoryRepo,
	tries *postgres.TransferRepo,
	selfTests *postgres.SelfTestRepo,
	ceremonies *postgres.CeremonyAttemptRepo,
	live transferservice.LiveAttempts,
	custodian *keyprotector.SignerCustodian,
	now func() time.Time,
) transferservice.SelfTestsParams {
	return transferservice.SelfTestsParams{
		Manager: manager, Vaults: vaults, Versions: versions, Accounts: accounts, Materials: materials,
		Certificates: certificates, Histories: histories, Tries: tries, Restores: tries,
		SelfTests: selfTests, Lifecycle: selfTests, Ceremonies: ceremonies, Live: live,
		Signer: custodian, Now: now,
	}
}

// ProvideSelfTestLive hands the self-tests the process's registry of live
// attempts: whether a self-test runs here, and the deadline its lease is
// held to.
func ProvideSelfTestLive(relay *workersannouncementresponder.Relay) transferservice.LiveAttempts {
	return relay
}

// ProvideTrySelfTests binds the self-tests of transfer tries to the
// announcement responder's port.
func ProvideTrySelfTests(selfTests *transferservice.SelfTests) workersannouncementresponder.TrySelfTests {
	return trySelfTests{selfTests: selfTests}
}

// ProvideAdoptedAttempts joins the two kinds of attempt row the relay answers
// for when this process does not run the attempt: the ceremony attempts
// and the self-tests of transfer tries, the ceremony first.
func ProvideAdoptedAttempts(
	ceremonies *accountservice.Ceremonies, selfTests *postgres.SelfTestRepo,
) workersannouncementresponder.AdoptedAttempts {
	return adoptedAttempts{ceremonies: ceremonies, selfTests: selfTests}
}

// ProvideRestoreAnnounced tells the announcement responder whether the hello
// announces share restore: a certificate of an account the node never
// admitted is kept as history only then.
func ProvideRestoreAnnounced(announcement pairing.Announcement) workersannouncementresponder.RestoreAnnouncement {
	return workersannouncementresponder.RestoreAnnouncement(announcement.AnnouncesShareRestore())
}
