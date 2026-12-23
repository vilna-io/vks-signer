package vaultservice

import (
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var (
	_ Repository             = (*postgres.VaultRepo)(nil)
	_ AnnouncementRepository = (*postgres.VaultRepo)(nil)
	_ Manager                = (*postgres.Manager)(nil)
	_ AuditAppender          = (*auditservice.Chain)(nil)
	_ HumanAuditAppender     = (*auditservice.Chain)(nil)
	_ Identity               = (*keyprotector.APICustodian)(nil)
	_ AnnouncementIdentity   = (*keyprotector.SignerCustodian)(nil)
	_ Authorizer             = (*authservice.Service)(nil)
	_ ChainManager           = (*postgres.Manager)(nil)
	_ VersionStore           = (*postgres.VaultVersionRepo)(nil)
	_ VaultRecords           = (*postgres.VaultVersionRepo)(nil)
	_ HeldLineages           = (*postgres.VaultVersionRepo)(nil)
	_ ChainVaults            = (*postgres.VaultRepo)(nil)
	_ RejectionStore         = (*postgres.VaultVersionRepo)(nil)
	_ DeadlineStore          = (*postgres.VaultVersionRepo)(nil)
	_ VaultLocker            = (*postgres.VaultRepo)(nil)
	_ RejectionSigner        = (*keyprotector.SignerCustodian)(nil)
	_ InvitationStore        = (*postgres.VaultVersionRepo)(nil)
	_ VaultAccounts          = (*postgres.AccountRepo)(nil)
)

func ProvideRepository(repo *postgres.VaultRepo) Repository { return repo }

func ProvideAnnouncementRepository(repo *postgres.VaultRepo) AnnouncementRepository { return repo }

func ProvideManager(manager *postgres.Manager) Manager { return manager }

// ProvideIdentity narrows the custodian to the one signing domain a vault
// decision may use. Only the API process holds a custodian that can sign one
// at all; the signer process's announcements see its public metadata only.
func ProvideIdentity(custodian *keyprotector.APICustodian) Identity { return custodian }

// ProvideAnnouncementIdentity narrows the signer process's custodian to the
// public half of its identity, which is all an announcement reads.
func ProvideAnnouncementIdentity(custodian *keyprotector.SignerCustodian) AnnouncementIdentity {
	return custodian
}

// ProvideAuditAppender binds the append-only chain. The adopting transaction
// is the caller: auditservice opens none of its own.
func ProvideAuditAppender(chain *auditservice.Chain) AuditAppender { return chain }

// ProvideHumanAuditAppender binds the same chain's attributed append. The
// decision transaction is the caller.
func ProvideHumanAuditAppender(chain *auditservice.Chain) HumanAuditAppender { return chain }

func ProvideAuthorizer(service *authservice.Service) Authorizer { return service }

// ProvideInvitationStore binds the managers' invitation list and the node's
// memory of a vault, read under the API process's role.
func ProvideInvitationStore(repo *postgres.VaultVersionRepo) InvitationStore { return repo }

// ProvideVaultAccounts binds the accounts a later version could leave unable
// to sign.
func ProvideVaultAccounts(repo *postgres.AccountRepo) VaultAccounts { return repo }

// The later versions of vaults and their chain, in the signer process: one
// unit of work per frame, over the version storage and the vaults table.

func ProvideChainManager(manager *postgres.Manager) ChainManager { return manager }

func ProvideVersionStore(repo *postgres.VaultVersionRepo) VersionStore { return repo }

func ProvideVaultRecords(repo *postgres.VaultVersionRepo) VaultRecords { return repo }

func ProvideHeldLineages(repo *postgres.VaultVersionRepo) HeldLineages { return repo }

func ProvideChainVaults(repo *postgres.VaultRepo) ChainVaults { return repo }

// The node's own rejections, in the signer process: the version storage, the
// vault row lock, and the one signing method of the signer custodian that
// produces a vault decision -- always a rejection by this signer.

func ProvideRejectionStore(repo *postgres.VaultVersionRepo) RejectionStore { return repo }

func ProvideDeadlineStore(repo *postgres.VaultVersionRepo) DeadlineStore { return repo }

func ProvideVaultLocker(repo *postgres.VaultRepo) VaultLocker { return repo }

func ProvideRejectionSigner(custodian *keyprotector.SignerCustodian) RejectionSigner {
	return custodian
}
