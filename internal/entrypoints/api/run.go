package api

import (
	"context"
	"errors"
	"net"

	"github.com/gokern/probez"
	"github.com/gokern/taskgroup"
	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	apimiddleware "github.com/vilna-io/vks-signer/internal/transport/api/middleware"
)

const binaryName = "api"

// wireGraph is the injector behind one name so a test can put a stub in front
// of it: export_test.go reassigns it to hold the graph build and watch what the
// probes say meanwhile.
//
//nolint:gochecknoglobals // the one seam export_test.go reassigns
var wireGraph = Wire

// notifyContext is the signal-context derivation behind one name so a test can
// see the context Run derived: export_test.go reassigns it, which lets the
// boot-signal test wait for the cancellation instead of guessing how long it
// takes.
//
//nolint:gochecknoglobals // the seam export_test.go reassigns
var notifyContext = bootstrap.NotifyContext

// Run starts the API process. It is the recover boundary and the signal
// context's owner: everything a panic below could reach is inside runProcess.
//
// The signal context is derived before anything dials, so a signal during the
// boot fails the boot — reported, with the defers run — instead of killing the
// process on Go's default action. After the boot the same cancellation is the
// operator's stop.
//
//nolint:nonamedreturns // RecoverInto must write a recovered panic into the named result.
func Run(ctx context.Context) (err error) {
	defer bootstrap.RecoverInto(&err)

	ctx, stop := notifyContext(ctx)
	defer stop()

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
		return werr.Wrapf(err, "loading api configuration")
	}

	// Immediately after configuration, before anything slower can hang without
	// the startup probe ever answering. Auto-live because this process spends
	// its whole life inside the HTTP server's accept loop: answering the probe
	// is the only honest evidence of liveness it has.
	err = bootstrap.InitProbez(cfg.Health.Port, probez.WithAutoLive())
	if err != nil {
		return werr.Wrapf(err, "starting api health probes")
	}
	defer bootstrap.ShutdownProbez()

	// Start probes and metrics before connecting to infrastructure so a startup
	// stall remains observable through runtime and build metrics.
	metrics, err := bootstrap.StartMetrics(cfg.Metrics.Port)
	if err != nil {
		return werr.Wrapf(err, "starting api metrics")
	}
	defer metrics.Shutdown()

	// Step 4: logger, reporter, and tracing.
	bootstrap.InitLogger(cfg.Log.Level)

	// Configure reporting after the logger so initialization has the same log destination.
	err = bootstrap.InitReporter(cfg.Reporter, binaryName)
	if err != nil {
		return werr.Wrapf(err, "initializing error reporter")
	}

	// Trace pipeline: the propagator, the resource and the provider the generated
	// server and every instrumented call read. Nothing leaves the process until an
	// operator names a collector. Built after the logger so a failure here and the
	// SDK's own diagnostics are logged, and before the meter provider so it closes
	// last.
	tracerProvider, err := bootstrap.ConfigureTracing(ctx, cfg.Tracing, binaryName)
	if err != nil {
		return werr.Wrapf(err, "configuring api tracing")
	}

	defer bootstrap.ShutdownTracing(ctx, tracerProvider)

	// Export generated operation metrics through the process registry.
	// Built after the logger so a failure here is logged, and registered after
	// metrics so the provider closes first.
	meterProvider, err := bootstrap.NewMeterProvider(metrics.Registry(), binaryName)
	if err != nil {
		return werr.Wrapf(err, "building the api meter provider")
	}

	defer bootstrap.ShutdownMeterProvider(ctx, meterProvider)

	bootstrap.WarnIfDrainCutsRequests(
		"SIGNER_API_SHUTDOWN_TIMEOUT", cfg.SignerAPI.ShutdownTimeout, bootstrap.LongestRequest(cfg.HTTP.RequestTimeout),
	)

	// Step 5: connect to PostgreSQL before opening application infrastructure.
	pool, err := bootstrap.NewPool(ctx, cfg.Database.URL, cfg.Postgres, metrics.Registry())
	if err != nil {
		return werr.Wrapf(err, "bootstrapping api database")
	}
	defer bootstrap.ShutdownPostgres(pool)

	// the request-serving counterpart of the signer's own
	// WarnIfPoolUndersized -- a pool larger than the admission cap has
	// connections nothing can ever reach.
	bootstrap.WarnIfPoolUnreachable(
		"API_DATABASE_URL", int(pool.Config().MaxConns), cfg.HTTP.MaxInFlight, "api_request",
	)

	// API never creates or replaces signer identity: it loads
	// what the signer process durably wrote, and refuses to start otherwise.
	repo := postgres.NewIdentityRepo(postgres.NewHandle(pool))
	custodian, err := bootstrap.OpenAPICustody(ctx, cfg.SignerData.Dir, repo)
	if err != nil {
		return werr.Wrapf(err, "opening api identity custody")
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
			err = errors.Join(err, werr.Wrapf(closeErr, "closing api identity custody"))
		}
	}()

	defer func() {
		cleanupErr := failCleanup()
		if cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()

	authService, err := prepareInitialOwner(ctx, pool, custodian, cfg)
	if err != nil {
		return err
	}

	// Step 6: Wire/composition of application and transport dependencies. The
	// graph is built before started is announced: a refusal in it is one of the
	// boot's refusals, and those belong inside the startup probe's budget rather
	// than the liveness probe's.
	hubTransport, transportErr := bootstrap.HubTransportCredentials(cfg.HubTransport)
	if transportErr != nil {
		return werr.Wrapf(transportErr, "configuring Hub transport")
	}

	lifecycle := statusservice.NewProcess()

	// The pending enrollment attempt is the process's, not the graph's: its
	// token has to be zeroized on process exit.
	// Deferred AFTER the custodian's own close is registered, so it runs
	// BEFORE it: the handlers have stopped by then, and identity custody is
	// still open for anything the drain was finishing.
	attempt := pairingservice.NewAttempt()

	defer func() {
		closeErr := attempt.Close()
		if closeErr != nil {
			err = errors.Join(err, werr.Wrapf(closeErr, "closing the pending Hub pairing"))
		}
	}()

	if observe.pairing != nil {
		observe.pairing(attempt)
	}

	handler, err := wireGraph(
		pool,
		custodian,
		lifecycle,
		attempt,
		cfg.Pairing,
		cfg.HTTP,
		tracerProvider,
		meterProvider,
		hubTransport,
		authService,
		apimiddleware.AllowedOrigins(cfg.Auth.AllowedOrigins),
	)
	if err != nil {
		return werr.Wrapf(err, "composing api dependencies")
	}

	// A signal that landed during a step with no context to cancel is a failed
	// boot too: nothing is serving yet, so there is nothing to drain.
	err = ctx.Err()
	if err != nil {
		return werr.Wrap(err)
	}

	// Step 7: probez.MarkStarted().
	probez.MarkStarted()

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
		return werr.Wrapf(err, "binding the api listener")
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

	err = bootstrap.RunTasks(ctx, tasks)
	if err != nil {
		return werr.Wrapf(err, "running api")
	}

	return nil
}

//nolint:unparam // lint uses wireinject, whose WireAuth panic stub hides the generated nonnil service return.
func prepareInitialOwner(
	ctx context.Context,
	pool *pgxpool.Pool,
	custodian *keyprotector.APICustodian,
	cfg config.APIEnv,
) (*authservice.Service, error) {
	contextErr := ctx.Err()
	if contextErr != nil {
		return nil, werr.Wrapf(contextErr, "preparing initial owner")
	}
	service, err := WireAuth(pool, custodian, cfg.Auth, func(userID auth.UserID, version int64) {
		_ = bootstrap.RemoveInitialOwnerCredentials(cfg.SignerData.Dir, userID, version)
	})
	if err != nil {
		return nil, werr.Wrapf(err, "composing authentication")
	}
	err = bootstrap.EnsureInitialOwner(ctx, service, cfg.SignerData.Dir)
	if err != nil {
		return nil, werr.Wrapf(err, "preparing initial owner")
	}

	return service, nil
}

func authSignerID(custodian *keyprotector.APICustodian) (ids.SignerID, error) {
	metadata, err := custodian.Metadata(context.Background())
	if err != nil {
		return ids.SignerID{}, werr.Wrapf(err, "reading authentication signer identity")
	}

	return metadata.SignerID, nil
}
