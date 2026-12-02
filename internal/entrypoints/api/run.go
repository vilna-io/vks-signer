package api

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/gokern/probez"
	"github.com/gokern/taskgroup"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	apihandlers "github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

const binaryName = "api"

// Run starts the API process. It is the recover boundary and nothing else:
// everything a panic below could reach is inside run.
//
//nolint:nonamedreturns // RecoverInto must write a recovered panic into the named result.
func Run(ctx context.Context) (err error) {
	defer bootstrap.RecoverInto(&err)

	return runProcess(ctx, observers{listening: nil, custody: nil, pairing: nil})
}

// observers are the two composition-time notifications this package hands to
// its own tests, because neither fact can be observed from outside the
// process: the address the listener actually bound (the configuration may say
// port 0), and the identity custodian the graph was composed with, whose
// zeroization has to be provably ordered against the HTTP task. Run passes the
// zero value, and every field is optional.
type observers struct {
	listening func(net.Addr)
	custody   func(*keyprotector.APICustodian)
	pairing   func(*pairingservice.Attempt)
}

// runProcess initializes infrastructure and binds HTTP before advertising
// readiness. Deferred cleanup closes process-owned resources after requests drain.
func runProcess(ctx context.Context, observe observers) (err error) {
	// Step 1: recover boundary, build-info banner, and runtime limits. The
	// recover boundary is Run's own defer, one level up.
	//
	bootstrap.LogBuildInfo(binaryName)

	// What the container granted this process, told to the runtime that has to
	// live inside it. Before anything allocates, and before the probe server
	// exists — which is why its own failure is warned rather than returned.
	bootstrap.ApplyRuntimeLimits()

	// Step 2: configuration.
	cfg, err := config.Load[config.APIEnv]()
	if err != nil {
		return fmt.Errorf("loading api configuration: %w", err)
	}

	// Immediately after configuration, before anything slower can hang without
	// the startup probe ever answering. Auto-live because this process spends
	// its whole life inside the HTTP server's accept loop: answering the probe
	// is the only honest evidence of liveness it has.
	err = bootstrap.InitProbez(cfg.Health.Port, probez.WithAutoLive())
	if err != nil {
		return fmt.Errorf("starting api health probes: %w", err)
	}
	defer bootstrap.ShutdownProbez()

	// Start probes and metrics before connecting to infrastructure so a startup
	// stall remains observable through runtime and build metrics.
	metrics, err := bootstrap.StartMetrics(cfg.Metrics.Port)
	if err != nil {
		return fmt.Errorf("starting api metrics: %w", err)
	}
	defer metrics.Shutdown()

	// Export generated operation metrics through the process registry.
	// Register shutdown after metrics so the provider closes first.
	meterProvider, err := bootstrap.NewMeterProvider(metrics.Registry(), binaryName)
	if err != nil {
		return fmt.Errorf("building the api meter provider: %w", err)
	}

	defer func() {
		recordMeterShutdownError(&err, bootstrap.ShutdownMeterProvider(context.WithoutCancel(ctx), meterProvider))
	}()

	// Step 4: logger, reporter, and tracing.
	bootstrap.InitLogger(cfg.Log.Level)

	// Configure reporting after the logger so initialization has the same log destination.
	err = bootstrap.InitReporter(cfg.Reporter, binaryName)
	if err != nil {
		return fmt.Errorf("initializing error reporter: %w", err)
	}

	bootstrap.WarnIfDrainCutsRequests(cfg.HTTP.RequestTimeout, cfg.SignerAPI.ShutdownTimeout)

	// Step 5: connect to PostgreSQL before opening application infrastructure.
	pool, err := bootstrap.NewPool(ctx, cfg.Database.URL, cfg.Postgres, metrics.Registry())
	if err != nil {
		return fmt.Errorf("bootstrapping api database: %w", err)
	}
	defer bootstrap.ShutdownPostgres(pool)

	// the request-serving counterpart of the signer's own
	// WarnIfPoolUndersized -- a pool larger than the admission cap has
	// connections nothing can ever reach.
	bootstrap.WarnIfPoolUnreachable(pool, cfg.HTTP.MaxInFlight, "api_request")

	// API never creates or replaces signer identity: it loads
	// what the signer process durably wrote, and refuses to start otherwise.
	repo := postgres.NewIdentityRepo(postgres.NewDatabase(pool))
	custodian, err := bootstrap.OpenAPICustody(ctx, cfg.SignerData.Dir, repo)
	if err != nil {
		return fmt.Errorf("opening api identity custody: %w", err)
	}

	if observe.custody != nil {
		observe.custody(custodian)
	}

	// Deferred here, so it runs after the task group has returned — and the
	// HTTP task does not return until its handlers have stopped. Identity
	// material is zeroized only once nothing can still need it.
	defer func() {
		closeContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.SignerData.ShutdownTimeout)
		defer cancel()

		closeErr := custodian.Close(closeContext)
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("closing api identity custody: %w", closeErr))
		}
	}()

	authService, err := prepareInitialOwner(ctx, pool, custodian, cfg)
	if err != nil {
		return err
	}

	// Step 6: probez.MarkStarted().
	probez.MarkStarted()

	// Step 7: Wire/composition of application and transport dependencies.
	hubTransport, transportErr := bootstrap.HubTransportCredentials(cfg.HubTransport)
	if transportErr != nil {
		return fmt.Errorf("configuring Hub transport: %w", transportErr)
	}

	lifecycle := apihandlers.NewLifecycle()

	// The pending enrollment attempt is the process's, not the graph's: its
	// token has to be zeroized on process exit.
	// Deferred AFTER the custodian's own close is registered, so it runs
	// BEFORE it: the handlers have stopped by then, and identity custody is
	// still open for anything the drain was finishing.
	attempt := pairingservice.NewAttempt()

	defer func() {
		closeErr := attempt.Close()
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("closing the pending Hub pairing: %w", closeErr))
		}
	}()

	if observe.pairing != nil {
		observe.pairing(attempt)
	}

	handler, err := Wire(
		pool,
		custodian,
		lifecycle,
		attempt,
		cfg.Pairing,
		cfg.HTTP,
		meterProvider,
		hubTransport,
		authService,
		apimiddleware.AllowedOrigins(cfg.Auth.AllowedOrigins),
		func(userID auth.UserID, version int64) {
			_ = bootstrap.RemoveInitialOwnerCredentials(cfg.SignerData.Dir, userID, version)
		},
	)
	if err != nil {
		return fmt.Errorf("composing api dependencies: %w", err)
	}

	// Step 8: construction and listener binding of tasks.
	tasks := taskgroup.New()
	tasks.Add(taskgroup.SignalTask())

	// Withdrawal is one act with two halves: the orchestrator learns it from
	// the probe, and a manager holding the SPA learns it from the status
	// projection. Both happen before the routing delay the task then waits out.
	serverTask, address, err := bootstrap.HTTPServerTask(
		binaryName,
		bootstrap.NewHTTPServer(handler, cfg.SignerAPI, cfg.HTTP.RequestTimeout),
		cfg.SignerAPI.ShutdownTimeout,
		cfg.SignerAPI.ShutdownDelay,
		func() {
			lifecycle.Drain()
			probez.Shutdown()
		},
	)
	if err != nil {
		return fmt.Errorf("binding the api listener: %w", err)
	}

	tasks.Add(serverTask)

	if observe.listening != nil {
		observe.listening(address)
	}

	// Step 9: probez.MarkReady() immediately before the root taskgroup runs.
	// After the listener is bound, deliberately: readiness never precedes the
	// port it vouches for, and a bind failure returns above with readiness
	// never claimed.
	probez.MarkReady()

	err = tasks.Run(ctx)
	if err != nil {
		return fmt.Errorf("running api: %w", err)
	}

	return nil
}

//nolint:unparam // lint uses wireinject, whose WireAuth panic stub hides the generated nonnil service return.
func prepareInitialOwner(
	ctx context.Context,
	pool *pgxpool.Pool,
	custodian *keyprotector.APICustodian,
	cfg config.APIEnv,
) (*auth_service.Service, error) {
	contextErr := ctx.Err()
	if contextErr != nil {
		return nil, fmt.Errorf("preparing initial owner: %w", contextErr)
	}
	service, err := WireAuth(pool, custodian, cfg.Auth)
	if err != nil {
		return nil, fmt.Errorf("composing authentication: %w", err)
	}
	err = bootstrap.EnsureInitialOwner(ctx, service, cfg.SignerData.Dir)
	if err != nil {
		return nil, fmt.Errorf("preparing initial owner: %w", err)
	}

	return service, nil
}

func authSignerID(custodian *keyprotector.APICustodian) (ids.SignerID, error) {
	metadata, err := custodian.Metadata(context.Background())
	if err != nil {
		return ids.SignerID{}, fmt.Errorf("reading authentication signer identity: %w", err)
	}

	return metadata.SignerID, nil
}

// recordMeterShutdownError retains cleanup failures alongside the process result.
func recordMeterShutdownError(target *error, shutdownErr error) {
	if shutdownErr != nil {
		*target = errors.Join(*target, fmt.Errorf("shutting down the api meter provider: %w", shutdownErr))
	}
}
