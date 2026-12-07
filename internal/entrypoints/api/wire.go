//go:build wireinject

package api

import (
	"net/http"

	"github.com/google/wire"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	contextservice "github.com/vilna-io/vks-signer/internal/app/transactioncontextservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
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
	authService *authservice.Service,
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
		ProvideTransactionContextProtector,
		ProvideAuthSignerID,
		ProvideBitcoinRPC,

		transportapi.ProviderSet,

		ProvideDatabase,
		ProvideBackendDescriptors,
		ProvideRequestTimeout,
		ProvideMaxInFlight,
		ProvideClock,
	))
}

// WireAuth composes the bootstrap owner service before transport starts.
func WireAuth(
	pool *pgxpool.Pool,
	custodian *keyprotector.APICustodian,
	cfg config.AuthConfig,
) (*authservice.Service, error) {
	panic(
		wire.Build(
			postgres.ProviderSet,
			authservice.ProviderSet,
			authcrypto.NewPasswordHasher,
			authcrypto.NewTOTPCodes,
			authcrypto.ProvidePasswordHasher,
			authcrypto.ProvideTOTPCodes,
			ProvideDatabase,
			ProvideAuthConfig,
			ProvideAuthProtector,
			ProvideAuthSignerID,
			ProvideClock,
		),
	)
}
