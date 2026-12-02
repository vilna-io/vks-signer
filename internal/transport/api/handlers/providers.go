package handlers

import (
	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	rpcsourceservice "github.com/vilna-io/vks-signer/internal/app/rpcsource_service"
	settingsservice "github.com/vilna-io/vks-signer/internal/app/settings_service"
	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
	contextservice "github.com/vilna-io/vks-signer/internal/app/transactioncontext_service"
	vaultservice "github.com/vilna-io/vks-signer/internal/app/vault_service"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

// Every binding below hands this package a whole application use case through
// the interface IT declares: transport never touches storage, the identity
// custodian or the audit chain.

var (
	_ IdentityReader     = (*keyprotector.APICustodian)(nil)
	_ PairingService     = (*pairingservice.Service)(nil)
	_ SettingsService    = (*settingsservice.Service)(nil)
	_ VaultService       = (*vaultservice.Service)(nil)
	_ AccountReader      = (*accountservice.Service)(nil)
	_ TransactionService = (*transactionservice.Service)(nil)
	_ AuditEventReader   = (*auditservice.Service)(nil)
)

// ProvideIdentityReader hands the API custodian to transport as the read-only
// surface it declares. The custodian can also sign; the interface is what
// keeps that capability out of the status projection's reach.
func ProvideIdentityReader(custodian *keyprotector.APICustodian) IdentityReader {
	return custodian
}

// ProvidePairingService routes every Hub-pairing question and action through
// the application service, so transport never touches storage or the Hub.
func ProvidePairingService(service *pairingservice.Service) PairingService { return service }

func ProvideSettingsService(service *settingsservice.Service) SettingsService { return service }

func ProvideVaultService(service *vaultservice.Service) VaultService { return service }

func ProvideAccountReader(service *accountservice.Service) AccountReader { return service }

func ProvideTransactionService(service *transactionservice.Service) TransactionService {
	return service
}

func ProvideAuditEventReader(service *auditservice.Service) AuditEventReader { return service }

func ProvideAuthService(service *auth_service.Service) AuthService { return service }

func ProvideRPCSourceService(s *rpcsourceservice.Service) RPCSourceService                 { return s }
func ProvideTransactionContextService(s *contextservice.Service) TransactionContextService { return s }
