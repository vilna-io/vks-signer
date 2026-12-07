package auditservice

import (
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var (
	_ ChainRepository = (*postgres.AuditEventRepo)(nil)
	_ EventReader     = (*postgres.AuditEventRepo)(nil)
	_ Manager         = (*postgres.Manager)(nil)
	_ RecordManager   = (*postgres.Manager)(nil)
	_ Identity        = (*keyprotector.APICustodian)(nil)
	_ Identity        = (*keyprotector.SignerCustodian)(nil)
)

func ProvideChainRepository(repo *postgres.AuditEventRepo) ChainRepository { return repo }

func ProvideEventReader(repo *postgres.AuditEventRepo) EventReader { return repo }

func ProvideManager(manager *postgres.Manager) Manager { return manager }

// ProvideRecordManager is the standalone append's own transaction boundary,
// separate from Manager because that one deliberately offers only a
// consistent read.
func ProvideRecordManager(manager *postgres.Manager) RecordManager { return manager }

// The chain is signed by whichever custodian the process holding it opened,
// and the two processes hold different ones. Both
// bindings live here rather than in a composition root because the port is
// this package's; which of them a binary composes is the root's choice.

func ProvideAPIIdentity(custodian *keyprotector.APICustodian) Identity { return custodian }

func ProvideSignerIdentity(custodian *keyprotector.SignerCustodian) Identity { return custodian }

func ProvideAuthorizer(service *authservice.Service) Authorizer { return service }
