//go:build wireinject

package api

import (
	"net/http"

	"github.com/google/wire"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/credentials"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	rpcsourceservice "github.com/vilna-io/vks-signer/internal/app/rpcsource_service"
	settingsservice "github.com/vilna-io/vks-signer/internal/app/settings_service"
	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
	contextservice "github.com/vilna-io/vks-signer/internal/app/transactioncontext_service"
	vaultservice "github.com/vilna-io/vks-signer/internal/app/vault_service"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/authcrypto"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubenrollment"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	transportapi "github.com/vilna-io/vks-signer/internal/transport/api"
	apihandlers "github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

//go:generate go tool wire

// Wire assembles the API process's storage, application and HTTP adapters.
//
// The pool, custodian, lifecycle, pending enrollment and meter provider are
// process-owned inputs; this graph does not construct or close them. Enrollment
// tokens are zeroized on process exit. Pairing and HTTP configuration also arrive
// from the composition root rather than being read inside transport adapters.
func Wire(
	pool *pgxpool.Pool,
	custodian *keyprotector.APICustodian,
	lifecycle *apihandlers.Lifecycle,
	attempt *pairingservice.Attempt,
	pairing config.PairingConfig,
	httpCfg config.APIHTTPConfig,
	meterProvider metric.MeterProvider,
	hubTransport credentials.TransportCredentials,
	authService *auth_service.Service,
	origins apimiddleware.AllowedOrigins,
	onActivated apihandlers.OwnerActivated,
) (http.Handler, error) {
	panic(wire.Build(
		postgres.ProviderSet,
		hubenrollment.NewWithTransport,

		accountservice.AuthenticatedProviderSet,
		auditservice.AuthenticatedProviderSet,
		pairingservice.ProviderSet,
		settingsservice.ProviderSet,
		transactionservice.AuthenticatedProviderSet,
		vaultservice.AuthenticatedProviderSet,
		rpcsourceservice.ProviderSet,
		contextservice.ProviderSet,
		postgres.NewRPCSourceRepo,
		ProvideRPCSourceProtector,
		ProvideAuthSignerID,
		ProvideBitcoinRPC,

		transportapi.ProviderSet,

		ProvideDatabase,
		ProvideBackendDescriptors,
		ProvideRequestTimeout,
		ProvideMaxInFlight,
	))
}

// WireAuth composes the bootstrap owner service before transport starts.
func WireAuth(
	pool *pgxpool.Pool,
	custodian *keyprotector.APICustodian,
	cfg config.AuthConfig,
) (*auth_service.Service, error) {
	panic(
		wire.Build(
			postgres.ProviderSet,
			auth_service.ProviderSet,
			authcrypto.NewPasswordHasher,
			authcrypto.NewTOTPCodes,
			authcrypto.ProvidePasswordHasher,
			authcrypto.ProvideTOTPCodes,
			ProvideDatabase,
			ProvideAuthConfig,
			ProvideAuthProtector,
			ProvideAuthSignerID,
			ProvideAuthClock,
		),
	)
}
