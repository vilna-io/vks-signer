package announcement_responder

import (
	"time"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
	vaultservice "github.com/vilna-io/vks-signer/internal/app/vault_service"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// Every port this package declares (service.go, relayplane.go) is bound here,
// each narrowed at the seam it crosses. The application services and the
// adapters on the other side never import this package.

var (
	_ IdentityMetadata            = (*keyprotector.SignerCustodian)(nil)
	_ vaultservice.Identity       = noDecisionIdentity{identity: nil}
	_ transactionservice.Identity = noDecisionIdentity{identity: nil}

	_ Vaults          = (*vaultservice.Announcements)(nil)
	_ AcceptedVaults  = (*postgres.VaultRepo)(nil)
	_ Accounts        = (*accountservice.Ceremonies)(nil)
	_ Admissions      = (*accountservice.Admissions)(nil)
	_ Ceremonies      = (*accountservice.Ceremonies)(nil)
	_ Transactions    = (*transactionservice.Announcements)(nil)
	_ Closer          = (*accountservice.Service)(nil)
	_ Evidence        = (*auditservice.Records)(nil)
	_ Envelopes       = (*keyprotector.SignerCustodian)(nil)
	_ AdoptedAttempts = (*accountservice.Ceremonies)(nil)
)

// The worker exposes its public identity but cannot sign manager decisions.
// It signs session hellos, certificate acceptances and audit links through
// separate custody capabilities; both decision bindings use noDecisionIdentity.

func ProvideVaultDecisionIdentity(custodian *keyprotector.SignerCustodian) vaultservice.Identity {
	return noDecisionIdentity{identity: custodian}
}

func ProvideTransactionDecisionIdentity(
	custodian *keyprotector.SignerCustodian,
) transactionservice.Identity {
	return noDecisionIdentity{identity: custodian}
}

// The application seams this worker reacts through.

func ProvideVaults(announcements *vaultservice.Announcements) Vaults { return announcements }

// ProvideAcceptedVaults hands the worker the vault repository directly: the
// one read this port names — the manifest THIS signer accepted, by its own
// hash — is already the repository's own method, so an interface wrapper here
// would narrow nothing.
func ProvideAcceptedVaults(repo *postgres.VaultRepo) AcceptedVaults { return repo }

// ProvideAccounts binds the account read to the signer process's own half of
// the account use case: what this worker needs is the aggregate a ceremony
// runs against, not the projection a manager receives.
func ProvideAccounts(ceremonies *accountservice.Ceremonies) Accounts { return ceremonies }

func ProvideAdmissions(admissions *accountservice.Admissions) Admissions { return admissions }

func ProvideCeremonies(ceremonies *accountservice.Ceremonies) Ceremonies { return ceremonies }

func ProvideTransactions(announcements *transactionservice.Announcements) Transactions {
	return announcements
}

// ProvideCloser narrows the account service to the one method the control
// plane may call on the Hub's word: the terminal statement about an account.
func ProvideCloser(service *accountservice.Service) Closer { return service }

func ProvideEvidence(records *auditservice.Records) Evidence { return records }

// The relay plane's two seams, narrowed here as every other adapter is: the
// identity custodian may seal and open envelopes and nothing else, and the
// ceremony service answers for one adopted attempt and nothing else.

func ProvideEnvelopes(custodian *keyprotector.SignerCustodian) Envelopes { return custodian }

func ProvideAdoptedAttempts(ceremonies *accountservice.Ceremonies) AdoptedAttempts {
	return ceremonies
}

func ProvideClock() Clock { return time.Now }
