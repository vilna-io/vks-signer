//go:build wireinject

package api

import (
	"net/http"

	"github.com/google/wire"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/credentials"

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
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/authcrypto"
	"github.com/vilna-io/vks-signer/internal/infrastructure/hubenrollment"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	transportapi "github.com/vilna-io/vks-signer/internal/transport/api"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

//go:generate go tool wire

// Wire assembles the API process's storage, application and HTTP adapters.
//
// The pool, custodian, lifecycle, pending enrollment and the tracer and meter providers are
// process-owned inputs; this graph does not construct or close them. Enrollment
// tokens are zeroized on process exit. Pairing and HTTP configuration also arrive
// from the composition root rather than being read inside transport adapters.
func Wire(
	pool *pgxpool.Pool,
	custodian *keyprotector.APICustodian,
	lifecycle statusservice.Lifecycle,
	attempt *pairingservice.Attempt,
	pairing config.PairingConfig,
	httpCfg config.APIHTTPConfig,
	tracerProvider trace.TracerProvider,
	meterProvider metric.MeterProvider,
	hubTransport credentials.TransportCredentials,
	authService *authservice.Service,
	origins apimiddleware.AllowedOrigins,
) (http.Handler, error) {
	panic(wire.Build(
		postgres.ProviderSet,
		hubenrollment.NewWithTransport,

		accountservice.ProviderSet,
		auditservice.ProviderSet,
		hubsupportservice.ProviderSet,
		pairingservice.ProviderSet,
		settingsservice.ProviderSet,
		statusservice.ProviderSet,
		transactionservice.ProviderSet,
		vaultservice.ProviderSet,
		rpcsourceservice.ProviderSet,
		contextservice.ProviderSet,
		postgres.NewRPCSourceRepo,
		ProvidePairingReader,
		ProvideSettingsReader,
		ProvideBackupFacts,
		ProvideRPCSourceProtector,
		ProvideTransactionContextProtector,
		ProvideAuthSignerID,
		ProvideBitcoinRPC,

		transportapi.ProviderSet,

		ProvideHandle,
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
	onActivated authservice.OwnerActivated,
) (*authservice.Service, error) {
	panic(
		wire.Build(
			postgres.ProviderSet,
			authservice.ProviderSet,
			authcrypto.NewPasswordHasher,
			authcrypto.NewTOTPCodes,
			authcrypto.ProvidePasswordHasher,
			authcrypto.ProvideTOTPCodes,
			ProvideHandle,
			ProvideAuthConfig,
			ProvideAuthProtector,
			ProvideAuthSignerID,
			ProvideClock,
		),
	)
}
