package transactioncontextservice

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/infrastructure/bitcoinrpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func ProvideManager(m *postgres.Manager) Manager                   { return m }
func ProvideAuthorizer(a *authservice.Service) Authorizer          { return a }
func ProvideTransactions(r *postgres.TransactionRepo) Transactions { return r }
func ProvideSources(r *postgres.RPCSourceRepo) Sources             { return r }
func ProvideLookup(c *bitcoinrpc.Client) Lookup                    { return c }
func ProvideClock() Clock                                          { return time.Now }
