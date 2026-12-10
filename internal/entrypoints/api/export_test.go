package api

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/credentials"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

// holdGraph puts a stub in front of the graph build that reports it was entered
// and then waits for release, so a test can read the probes while the build is
// in progress. Restoring the injector is registered on t; release is idempotent.
func holdGraph(t *testing.T) (<-chan struct{}, func()) {
	t.Helper()

	reached := make(chan struct{})
	gate := make(chan struct{})
	previous := wireGraph

	wireGraph = func(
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
		close(reached)
		<-gate

		return previous(
			pool,
			custodian,
			lifecycle,
			attempt,
			pairing,
			httpCfg,
			tracerProvider,
			meterProvider,
			hubTransport,
			authService,
			origins,
		)
	}

	var once sync.Once

	release := func() { once.Do(func() { close(gate) }) }

	t.Cleanup(func() {
		release()

		wireGraph = previous
	})

	return reached, release
}

// watchSignalContext makes Run report the signal context it derives on the
// returned channel; restoring the derivation is registered on t.
func watchSignalContext(t *testing.T) <-chan context.Context {
	t.Helper()

	derived := make(chan context.Context, 1)
	previous := notifyContext

	notifyContext = func(parent context.Context) (context.Context, context.CancelFunc) {
		ctx, stop := previous(parent)
		derived <- ctx

		return ctx, stop
	}

	t.Cleanup(func() { notifyContext = previous })

	return derived
}
