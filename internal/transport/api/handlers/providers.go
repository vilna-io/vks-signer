package handlers

import (
	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/hubsupportservice"
	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	contextservice "github.com/vilna-io/vks-signer/internal/app/transactioncontextservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
)

// Every binding below hands this package a whole application use case through
// the interface IT declares: transport never touches storage, the identity
// custodian or the audit chain.

var (
	_ StatusService      = (*statusservice.Service)(nil)
	_ HubSupportService  = (*hubsupportservice.Service)(nil)
	_ PairingService     = (*pairingservice.Service)(nil)
	_ SettingsService    = (*settingsservice.Service)(nil)
	_ VaultService       = (*vaultservice.Service)(nil)
	_ AccountReader      = (*accountservice.Service)(nil)
	_ TransactionService = (*transactionservice.Service)(nil)
	_ AuditEventReader   = (*auditservice.Service)(nil)
)

// ProvideStatusService hands the status to transport through the port it
// declares.
func ProvideStatusService(service *statusservice.Service) StatusService { return service }

// ProvideHubSupportService hands the Hub support read to transport through the
// port it declares.
func ProvideHubSupportService(service *hubsupportservice.Service) HubSupportService { return service }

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

func ProvideAuthService(service *authservice.Service) AuthService { return service }

func ProvideRPCSourceService(s *rpcsourceservice.Service) RPCSourceService                 { return s }
func ProvideTransactionContextService(s *contextservice.Service) TransactionContextService { return s }
