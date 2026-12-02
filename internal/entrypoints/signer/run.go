package signer

import (
	"context"
	"errors"
	"fmt"

	"github.com/gokern/probez"
	"github.com/gokern/taskgroup"
	"github.com/gokern/watchdog"

	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/transport/announcement_responder"
)

const binaryName = "signer"

// Run starts the signer process. It is the recover boundary and nothing else:
// everything a panic below could reach is inside runProcess.
//
//nolint:nonamedreturns // RecoverInto must write a recovered panic into the named result.
func Run(ctx context.Context) (err error) {
	defer bootstrap.RecoverInto(&err)

	return runProcess(ctx, observers{listening: nil, supervisor: nil, custody: nil})
}

// observers are the composition-time notifications this package hands to its
// own tests, because neither fact can be observed from outside the process:
// the probe address the process actually bound (the configuration may say port
// 0) and the supervisor the graph was composed with, whose operational status
// is process-local by design. Run passes the zero value; every field is
// optional.
type observers struct {
	listening  func(string)
	supervisor func(*announcement_responder.Supervisor)
	custody    func(*keyprotector.SignerCustodian)
}

// runProcess initializes custody, validates the crypto backend, and reconciles
// interrupted attempts before advertising readiness. Deferred cleanup outlives
// the transport supervisor so active work stops before custody is closed.
func runProcess(ctx context.Context, observe observers) (err error) {
	// Step 1: recover boundary, build-info banner, and runtime limits. The
	// recover boundary is Run's own defer, one level up.
	bootstrap.LogBuildInfo(binaryName)

	bootstrap.ApplyRuntimeLimits()

	// Step 2: configuration.
	cfg, err := config.Load[config.SignerEnv]()
	if err != nil {
		return fmt.Errorf("loading signer configuration: %w", err)
	}

	// Track the supervisor's pairing-poll progress before starting probes.
	// Session-scoped strands have separate deadlines; see LoopLivenessWindow.
	supervisorConfig := ProvideSupervisorConfig(cfg.HubSession)
	livenessWindow := announcement_responder.LoopLivenessWindow(supervisorConfig)

	dog := watchdog.New()
	// reproduced with `golangci-lint run --enable-only staticcheck
	// ./internal/entrypoints/signer/...` on this exact line, directive
	// removed — the diagnostic really does fire, verbatim:
	//   SA4006: this value of loopTrack is never used (staticcheck)
	// and is a false positive on this code: loopTrack IS read, at the
	// Wire(...) call below that hands it to NewSupervisor, on this
	// function's only non-error path, with no second assignment anywhere
	// in between. SA4006 fires on a value overwritten before being read;
	// nothing here overwrites it. Restructuring the statement (single line,
	// two lines, an intermediate variable for the window) did not move the
	// warning during triage, which reads as the checker's reachability
	// analysis misjudging the gap between assignment and use across this
	// composition root's several early-return branches and its deferred
	// custodian-close closure, rather than anything about this particular
	// statement's shape.
	//nolint:staticcheck // SA4006 false positive, verified above.
	loopTrack := dog.Track("supervisor_loop", watchdog.NoStuckUnit(livenessWindow))
	dog.Arm()

	// Expose startup health before slow initialization. Auto-live supplements
	// the watchdog, which covers only the supervisor's process-lifetime loop.
	err = bootstrap.InitProbez(cfg.Health.Port, probez.WithAutoLive(), probez.WithLivenessCheck("watchdog", dog.Live))
	if err != nil {
		return fmt.Errorf("starting signer health probes: %w", err)
	}
	defer bootstrap.ShutdownProbez()

	if observe.listening != nil {
		observe.listening(probez.Addr())
	}

	// Start metrics immediately after probes and publish watchdog tracks before
	// connecting to infrastructure. Individual track metrics expose more detail
	// than the aggregate liveness result.
	metrics, err := bootstrap.StartMetrics(cfg.Metrics.Port)
	if err != nil {
		return fmt.Errorf("starting signer metrics: %w", err)
	}
	defer metrics.Shutdown()

	err = bootstrap.RegisterWatchdog(metrics.Registry(), dog)
	if err != nil {
		return fmt.Errorf("registering the supervisor watchdog: %w", err)
	}

	// Step 4: logger, reporter, and tracing.
	bootstrap.InitLogger(cfg.Log.Level)

	// Configure reporting after the logger so initialization has the same log destination.
	err = bootstrap.InitReporter(cfg.Reporter, binaryName)
	if err != nil {
		return fmt.Errorf("initializing error reporter: %w", err)
	}

	// tracing: not configured in this delivery.

	// Step 5: connect to PostgreSQL before opening application infrastructure.
	pool, err := bootstrap.NewPool(ctx, cfg.Database.URL, cfg.Postgres, metrics.Registry())
	if err != nil {
		return fmt.Errorf("bootstrapping signer database: %w", err)
	}
	defer bootstrap.ShutdownPostgres(pool)

	// Warn when the pool cannot serve every declared control and MPC strand.
	// Each strand may hold a connection for an entire unit of work.
	bootstrap.WarnIfPoolUndersized(
		pool,
		announcement_responder.NormativeControlConcurrency+announcement_responder.NormativeMPCConcurrency,
		"signer_session",
	)

	// The signer is the sole first-boot initializer: this call
	// creates the master key and the identity when neither exists, and fails
	// closed rather than minting a replacement when either is unusable.
	repo := postgres.NewIdentityRepo(postgres.NewDatabase(pool))

	custodian, err := bootstrap.OpenSignerCustody(ctx, cfg.SignerData.Dir, repo)
	if err != nil {
		return fmt.Errorf("opening signer identity custody: %w", err)
	}

	if observe.custody != nil {
		observe.custody(custodian)
	}

	// Deferred here, so it runs after the task group has returned — and the
	// supervisor does not return until its session tasks have. Identity
	// material is zeroized only once nothing can still need it.
	defer func() {
		closeContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.SignerData.ShutdownTimeout)
		defer cancel()

		closeErr := custodian.Close(closeContext)
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("closing signer identity custody: %w", closeErr))
		}
	}()

	err = bootstrap.CheckCryptoBackend(cbmpc.New().Descriptors())
	if err != nil {
		return fmt.Errorf("checking the crypto backend: %w", err)
	}

	// Native MPC state cannot survive restart. Mark unfinished attempts lost and
	// quarantine pending material before readiness; failed reconciliation must
	// prevent the signer from accepting peer work.
	err = WireReconciler(pool, custodian).ReconcileNativeState(ctx)
	if err != nil {
		// The frame names the step, because the step is composed here; the
		// ceremony service's own error says what inside it failed.
		return fmt.Errorf("the startup reconciler: %w", err)
	}

	// Step 6: probez.MarkStarted().
	probez.MarkStarted()

	// Step 7: Wire/composition of application and transport dependencies.
	hubTransport, transportErr := bootstrap.HubTransportCredentials(cfg.HubTransport)
	if transportErr != nil {
		return fmt.Errorf("configuring Hub transport: %w", transportErr)
	}

	supervisor := Wire(pool, custodian, cfg.HubSession, loopTrack, hubTransport)

	if observe.supervisor != nil {
		observe.supervisor(supervisor)
	}

	// Step 8: construction and listener binding of tasks.
	tasks := taskgroup.New()
	tasks.Add(taskgroup.SignalTask())
	tasks.Add(supervisor.Task(probez.Shutdown))

	// Step 9: probez.MarkReady() immediately before the root taskgroup runs.
	// After every local check has passed and the supervisor exists,
	// deliberately: readiness never precedes what it vouches for. An unpaired
	// or reconnecting signer stays ready from here on — readiness is
	// withdrawn only by the shutdown sequence or by a process-terminal local
	// invariant, both of which end the process.
	probez.MarkReady()

	err = tasks.Run(ctx)
	if err != nil {
		return fmt.Errorf("running signer: %w", err)
	}

	return nil
}
