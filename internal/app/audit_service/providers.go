package audit_service

import (
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

var (
	_ Repository    = (*postgres.AuditEventRepo)(nil)
	_ Manager       = (*postgres.Manager)(nil)
	_ RecordManager = (*postgres.Manager)(nil)
	_ Identity      = (*keyprotector.APICustodian)(nil)
	_ Identity      = (*keyprotector.SignerCustodian)(nil)
)

func ProvideRepository(repo *postgres.AuditEventRepo) Repository { return repo }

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

func ProvideAuthorizer(service *auth_service.Service) Authorizer { return service }
