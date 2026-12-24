package api

import (
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/app/transactioncontextservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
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

// ProvideHandle adapts the pool to the repository handle. The pool itself is
// opened and closed by the entrypoint, which is why nothing in the graph below
// ever sees it.
func ProvideHandle(pool *pgxpool.Pool) postgres.Handle {
	return postgres.NewHandle(pool)
}

// Signing and family View construction remain in the worker. The API's optional
// context consumer only decodes accepted Bitcoin parameters; it does not prepare
// plans, select a signing registry or admit any new network for signing.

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

func ProvidePairingReader(service *pairingservice.Service) statusservice.PairingReader {
	return pairingReader{service: service}
}

func ProvideSettingsReader(service *settingsservice.Service) statusservice.SettingsReader {
	return settingsReader{service: service}
}

// ProvideBackupFacts joins the two reads an invitation's restorability needs:
// the vault's confirmed backup rounds and the recovery key issues its
// holders still hold, each from the repository that keeps it, under this
// process's role.
func ProvideBackupFacts(rounds *postgres.BackupRepo, keys *postgres.RecoveryKeyRepo) vaultservice.BackupFacts {
	return backupFactReads{rounds: rounds, keys: keys}
}
