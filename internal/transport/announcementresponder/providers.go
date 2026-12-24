package announcementresponder

import (
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// Every port this package declares (ports.go) is bound here, which is what
// lets a composition root compose one set rather than repeat eleven bindings.
// The adapters on the other side never import this package.

var (
	_ PairingRepository  = (*postgres.HubPairingRepo)(nil)
	_ SettingsRepository = (*postgres.SettingsRepo)(nil)
	_ SupportRepository  = (*postgres.HubSupportRepo)(nil)
	_ TransactionManager = (*postgres.Manager)(nil)
	_ SessionIdentity    = (*keyprotector.SignerCustodian)(nil)
	_ ControlReactions   = (*workersannouncementresponder.Worker)(nil)
	_ MPCReactions       = (*workersannouncementresponder.Worker)(nil)
	_ SessionDrain       = (*workersannouncementresponder.Worker)(nil)
	_ VaultSessions      = (*workersannouncementresponder.VaultPlane)(nil)
	_ BackupSessions     = (*workersannouncementresponder.BackupPlane)(nil)
)

func ProvidePairingRepository(repo *postgres.HubPairingRepo) PairingRepository { return repo }

func ProvideTransactionManager(manager *postgres.Manager) TransactionManager { return manager }

// ProvideSettingsRepository hands the settings singleton to the session as the
// two things it does with it: read the name to announce, and record what the
// Hub answered. The repository can also write the NAME half, which is the API
// process's capability; the interface is what keeps it out of this process's
// reach, exactly as ProvideSessionIdentity narrows the custodian.
func ProvideSettingsRepository(repo *postgres.SettingsRepo) SettingsRepository { return repo }

// ProvideSupportRepository hands the Hub support record to the session, which
// writes what the Hub answered to each hello for the API process to read.
func ProvideSupportRepository(repo *postgres.HubSupportRepo) SupportRepository { return repo }

// ProvideSessionIdentity hands the signer custodian to the session as the two
// capabilities it needs and no more: this signer's public metadata, and a
// signature over the canonical hello body. The custodian can also seal, open
// and access account material; the interface is what keeps those out of the
// session's reach.
func ProvideSessionIdentity(custodian *keyprotector.SignerCustodian) SessionIdentity {
	return custodian
}

// The worker seams. The runtime routes; the worker layer reacts.

func ProvideControlReactions(worker *workersannouncementresponder.Worker) ControlReactions {
	return worker
}

// ProvideMPCReactions binds the relay plane to the WORKER rather than to the
// registry: applying an attempt-terminal condition needs both the live
// computation and the attempt row, and the worker is the one thing that has
// both.
func ProvideMPCReactions(worker *workersannouncementresponder.Worker) MPCReactions { return worker }

// ProvideSessionDrain aborts native computations and terminates their attempts
// before quarantining uncommitted shares. Transport owns the order; the worker
// implements both operations.
func ProvideSessionDrain(worker *workersannouncementresponder.Worker) SessionDrain { return worker }

// ProvideVaultSessions binds the vault plane each session publishes itself
// to: one for the whole process, so the workers asking through it reach
// whichever session is attached.
func ProvideVaultSessions(plane *workersannouncementresponder.VaultPlane) VaultSessions { return plane }

// ProvideBackupSessions binds the backup plane each session attaches its
// backup strand to: one for the whole process, which keeps nothing across
// sessions.
func ProvideBackupSessions(plane *workersannouncementresponder.BackupPlane) BackupSessions {
	return plane
}
