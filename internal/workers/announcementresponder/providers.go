package announcementresponder

import (
	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// Every port this package declares (service.go, relayplane.go) is bound here,
// each narrowed at the seam it crosses. The application services and the
// adapters on the other side never import this package.

var (
	_ vaultservice.LineageRequester = (*VaultPlane)(nil)
	_ vaultservice.ConflictReporter = (*VaultPlane)(nil)

	_ Vaults        = (*vaultservice.Announcements)(nil)
	_ VaultVersions = (*vaultservice.Versions)(nil)
	_ VersionReader = (*postgres.VaultVersionRepo)(nil)
	_ Accounts      = (*accountservice.Ceremonies)(nil)
	_ Transfers     = (*transferservice.Transfers)(nil)
	_ Evidence      = (*auditservice.Records)(nil)
	_ Envelopes     = (*keyprotector.SignerCustodian)(nil)
	_ Identity      = (*keyprotector.SignerCustodian)(nil)
)

// The application seams this worker reacts through.

func ProvideVaults(announcements *vaultservice.Announcements) Vaults { return announcements }

func ProvideVaultVersions(versions *vaultservice.Versions) VaultVersions { return versions }

// The vault plane is how the later-version service reaches the Hub: it asks
// for lineages and reports conflicts through whichever session is attached.

func ProvideLineageRequester(plane *VaultPlane) vaultservice.LineageRequester { return plane }

func ProvideConflictReporter(plane *VaultPlane) vaultservice.ConflictReporter { return plane }

// ProvideVersionReader hands the worker the vault version repository
// directly: the two reads this port names — a vault version by its own hash
// and a vault's chain of final versions — are already the repository's own
// methods, so an interface wrapper here would narrow nothing.
func ProvideVersionReader(repo *postgres.VaultVersionRepo) VersionReader { return repo }

// ProvideAccounts binds the account read to the signer process's own half of
// the account use case: what this worker needs is the aggregate a ceremony
// runs against, not the projection a manager receives.
func ProvideAccounts(ceremonies *accountservice.Ceremonies) Accounts { return ceremonies }

// ProvideTransfers binds the admission of change runs to the signer
// process's own service of it.
func ProvideTransfers(transfers *transferservice.Transfers) Transfers { return transfers }

func ProvideEvidence(records *auditservice.Records) Evidence { return records }

// The relay plane's envelope seam, narrowed here as every other adapter is:
// the identity custodian may seal and open envelopes and nothing else.

func ProvideEnvelopes(custodian *keyprotector.SignerCustodian) Envelopes { return custodian }

// ProvideIdentity narrows the identity custodian to the node's public
// identity: the worker reads its own signer id and nothing else of it.
func ProvideIdentity(custodian *keyprotector.SignerCustodian) Identity { return custodian }

// ProvideVaultPlaneStore is the read the vault plane makes when a session
// attaches: the conflicts are in the vault's version memory.
func ProvideVaultPlaneStore(versions *postgres.VaultVersionRepo) VaultPlaneStore {
	return versions
}
