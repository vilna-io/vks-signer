package announcementresponder

import (
	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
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

	_ Vaults          = (*vaultservice.Announcements)(nil)
	_ VaultVersions   = (*vaultservice.Versions)(nil)
	_ VersionReader   = (*postgres.VaultVersionRepo)(nil)
	_ Accounts        = (*accountservice.Ceremonies)(nil)
	_ Evidence        = (*auditservice.Records)(nil)
	_ Envelopes       = (*keyprotector.SignerCustodian)(nil)
	_ AdoptedAttempts = (*accountservice.Ceremonies)(nil)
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

func ProvideEvidence(records *auditservice.Records) Evidence { return records }

// The relay plane's two seams, narrowed here as every other adapter is: the
// identity custodian may seal and open envelopes and nothing else, and the
// ceremony service answers for one adopted attempt and nothing else.

func ProvideEnvelopes(custodian *keyprotector.SignerCustodian) Envelopes { return custodian }

func ProvideAdoptedAttempts(ceremonies *accountservice.Ceremonies) AdoptedAttempts {
	return ceremonies
}

// ProvideVaultPlaneStore joins the two reads the vault plane makes when a
// session attaches: the restored-vault mark is on the vault row, the
// conflicts are in the vault's version memory.
func ProvideVaultPlaneStore(vaults *postgres.VaultRepo, versions *postgres.VaultVersionRepo) VaultPlaneStore {
	return VaultPlaneReads{Restored: vaults, Recorded: versions}
}
