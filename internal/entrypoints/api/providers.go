package api

import (
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	"github.com/vilna-io/vks-signer/internal/app/transactioncontextservice"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/bitcoinrpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

// What is left in this composition root is what only this process can state:
// the pool it owns, the suites it admits, and the two bounds its own
// configuration carries. Every pure port binding lives in the package that
// declares the port.

// ProvideDatabase adapts the pool to the repository handle. The pool itself is
// opened and closed by the entrypoint, which is why nothing in the graph below
// ever sees it.
func ProvideDatabase(pool *pgxpool.Pool) *postgres.Database {
	return postgres.NewDatabase(pool)
}

// Signing and family View construction remain in the worker. The API's optional
// context consumer only decodes accepted Bitcoin parameters; it does not prepare
// plans, select a signing registry or admit any new network for signing.

// noCeremonyDescriptors, this process's answer to the account service's
// admission seam, lives in descriptors.go: a method cannot stand in a
// providers.go, which lint:providers holds to wiring and nothing else

// ProvideBackendDescriptors hands the account service this process's own
// answer to the admission seam: the empty list of descriptors.go, which is the
// honest one for a process that runs no ceremony at all.
func ProvideBackendDescriptors() accountservice.BackendDescriptors {
	return noCeremonyDescriptors{}
}

// ProvideRequestTimeout and ProvideMaxInFlight hand transport the two chain
// bounds as the plain typed values it declares, read from this
// process's own configuration rather than the config struct itself
// — transport/api never imports internal/config.
func ProvideRequestTimeout(cfg config.APIHTTPConfig) apimiddleware.RequestTimeout {
	return apimiddleware.RequestTimeout(cfg.RequestTimeout)
}

func ProvideMaxInFlight(cfg config.APIHTTPConfig) apimiddleware.MaxInFlight {
	return apimiddleware.MaxInFlight(cfg.MaxInFlight)
}

func ProvideAuthConfig(cfg config.AuthConfig) authservice.Config {
	return authservice.Config{
		TempPasswordTTL:   cfg.TempPasswordTTL,
		SessionTTL:        cfg.SessionTTL,
		SessionIdleTTL:    cfg.SessionIdleTTL,
		LimitedSessionTTL: cfg.LimitedSessionTTL,
		TOTPDraftTTL:      cfg.TOTPDraftTTL,
	}
}
func ProvideAuthProtector(custodian *keyprotector.APICustodian) authservice.TOTPProtector {
	return custodian.TOTPProtector()
}
func ProvideAuthSignerID(custodian *keyprotector.APICustodian) (ids.SignerID, error) {
	return authSignerID(custodian)
}

// ProvideClock hands the process's one UTC clock to every service of the graph.
func ProvideClock() func() time.Time { return bootstrap.Clock }

func ProvideRPCSourceProtector(c *keyprotector.APICustodian) rpcsourceservice.Protector {
	return c.RPCSourceProtector()
}

// ProvideTransactionContextProtector binds the same custody capability to the
// port the transaction-context service calls.
func ProvideTransactionContextProtector(c *keyprotector.APICustodian) transactioncontextservice.Protector {
	return c.RPCSourceProtector()
}

func ProvideBitcoinRPC(cfg config.APIHTTPConfig) *bitcoinrpc.Client {
	return bitcoinrpc.New(cfg.RequestTimeout)
}
