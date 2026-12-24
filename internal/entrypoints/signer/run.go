package signer

import (
	"context"
	"errors"

	"github.com/gokern/probez"
	"github.com/gokern/taskgroup"
	"github.com/gokern/watchdog"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/bootstrap"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
	workersexpirysweep "github.com/vilna-io/vks-signer/internal/workers/expirysweep"
)

const binaryName = "signer"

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

// withdrawReadiness is the readiness withdrawal behind one name so a test can
// hold the drain right after readiness turns red: export_test.go wraps it, which
// lets the shutdown-order test sample the probe while the stop is parked there
// instead of racing the rest of the drain.
//
//nolint:gochecknoglobals // the seam export_test.go wraps
var withdrawReadiness = probez.Shutdown

// Run starts the signer process. It is the recover boundary and the signal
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

	return runProcess(ctx, observers{listening: nil, supervisor: nil, custody: nil, watchdog: nil})
}

// observers are the composition-time notifications this package hands to its
// own tests, because neither fact can be observed from outside the process:
// the probe address the process actually bound (the configuration may say port
// 0), the supervisor the graph was composed with, whose operational status is
// process-local by design, and the watchdog, whose arming the order tests
// watch. Run passes the zero value; every field is optional.
type observers struct {
	listening  func(string)
	supervisor func(*announcementresponder.Supervisor)
	custody    func(*keyprotector.SignerCustodian)
	watchdog   func(*watchdog.Watchdog)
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
		return werr.Wrapf(err, "loading signer configuration")
	}

	// Track the supervisor's pairing-poll progress before starting probes.
	// Session-scoped strands have separate deadlines; see LoopLivenessWindow.
	supervisorConfig := ProvideSupervisorConfig(cfg.HubSession)
	livenessWindow := announcementresponder.LoopLivenessWindow(supervisorConfig)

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

	// The expiry sweep proves each of its statements against a window derived
	// from its own cadence and statement bound.
	//
	// SA4006 fires here for the reason it fires on loopTrack above: the value
	// is read at the WireExpirySweep call below, on the one non-error path.
	//
	//nolint:staticcheck // SA4006 false positive, see above.
	expiryTrack := dog.Track(
		"expiry_sweep",
		watchdog.MaxSilence(workersexpirysweep.LivenessWindow(cfg.Expiry.Interval, cfg.Expiry.Timeout)),
	)

	if observe.watchdog != nil {
		observe.watchdog(dog)
	}

	// Expose startup health before slow initialization. Auto-live supplements
	// the watchdog, which covers only the supervisor's process-lifetime loop.
	err = bootstrap.InitProbez(cfg.Health.Port, probez.WithAutoLive(), probez.WithLivenessCheck("watchdog", dog.Live))
	if err != nil {
		return werr.Wrapf(err, "starting signer health probes")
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
		return werr.Wrapf(err, "starting signer metrics")
	}
	defer metrics.Shutdown()

	err = bootstrap.RegisterWatchdog(metrics.Registry(), dog)
	if err != nil {
		return werr.Wrapf(err, "registering the supervisor watchdog")
	}

	// Step 4: logger, reporter, and tracing.
	bootstrap.InitLogger(cfg.Log.Level)

	// Configure reporting after the logger so initialization has the same log destination.
	err = bootstrap.InitReporter(cfg.Reporter, binaryName)
	if err != nil {
		return werr.Wrapf(err, "initializing error reporter")
	}

	// Trace pipeline: the propagator, the resource and the provider instrumented
	// code reads. Nothing leaves the process until an operator names a collector.
	// Built after the logger so a failure here and the SDK's own diagnostics are
	// logged.
	tracerProvider, err := bootstrap.ConfigureTracing(ctx, cfg.Tracing, binaryName)
	if err != nil {
		return werr.Wrapf(err, "configuring signer tracing")
	}

	defer bootstrap.ShutdownTracing(ctx, tracerProvider)

	// Step 5: connect to PostgreSQL before opening application infrastructure.
	pool, err := bootstrap.NewPool(ctx, cfg.Database.URL, cfg.Postgres, metrics.Registry())
	if err != nil {
		return werr.Wrapf(err, "bootstrapping signer database")
	}
	defer bootstrap.ShutdownPostgres(pool)

	// Warn when the pool cannot serve every declared control, MPC and backup
	// strand. Each strand may hold a connection for an entire unit of work.
	bootstrap.WarnIfPoolUndersized(
		"SIGNER_DATABASE_URL",
		int(pool.Config().MaxConns),
		announcementresponder.NormativeControlConcurrency+announcementresponder.NormativeMPCConcurrency+
			announcementresponder.NormativeBackupConcurrency,
		"signer_session",
	)

	// The signer is the sole first-boot initializer: this call
	// creates the master key and the identity when neither exists, and fails
	// closed rather than minting a replacement when either is unusable.
	repo := postgres.NewIdentityRepo(postgres.NewHandle(pool))

	custodian, err := bootstrap.OpenSignerCustody(ctx, cfg.SignerData.Dir, repo)
	if err != nil {
		return werr.Wrapf(err, "opening signer identity custody")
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
			err = errors.Join(err, werr.Wrapf(closeErr, "closing signer identity custody"))
		}
	}()

	err = bootstrap.CheckCryptoBackend(cbmpc.New().Descriptors())
	if err != nil {
		return werr.Wrapf(err, "checking the crypto backend")
	}

	// Native MPC state cannot survive restart. Mark unfinished attempts lost and
	// quarantine pending material before readiness; failed reconciliation must
	// prevent the signer from accepting peer work.
	err = WireReconciler(pool, custodian).ReconcileNativeState(ctx)
	if err != nil {
		// The frame names the step, because the step is composed here; the
		// ceremony service's own error says what inside it failed.
		return werr.Wrapf(err, "the startup reconciler")
	}

	// Step 6: Wire/composition of application and transport dependencies. The
	// graph is built before started is announced: a refusal in it is one of the
	// boot's refusals, and those belong inside the startup probe's budget rather
	// than the liveness probe's.
	hubTransport, transportErr := bootstrap.HubTransportCredentials(cfg.HubTransport)
	if transportErr != nil {
		return werr.Wrapf(transportErr, "configuring Hub transport")
	}

	// What every hello says about this build, composed once and logged once:
	// the release an operator sees on the Hub is the one this line names. The
	// capabilities come from the very chain set the graph below serves.
	chains := ProvideChainSet()

	announcement, err := ProvideAnnouncement(appinfo.Version, chains)
	if err != nil {
		return werr.Wrapf(err, "composing the hello announcement")
	}

	log.Info().Str("release", announcement.Release.String()).
		Strs("capabilities", pairing.CapabilityNames(announcement.Capabilities)).
		Msg("announcing this release to the Hub")

	supervisor, err := wireGraph(pool, custodian, cfg.HubSession, loopTrack, hubTransport, chains, announcement)
	if err != nil {
		return werr.Wrapf(err, "composing the signer process")
	}

	sweep, err := WireExpirySweep(pool, custodian, cfg.Expiry, expiryTrack)
	if err != nil {
		return werr.Wrapf(err, "composing the expiry sweep")
	}

	if observe.supervisor != nil {
		observe.supervisor(supervisor)
	}

	// A signal that landed during a step with no context to cancel is a failed
	// boot too: nothing is serving yet, so there is nothing to drain.
	err = ctx.Err()
	if err != nil {
		return werr.Wrap(err)
	}

	// Step 7: probez.MarkStarted(), then the watchdog's arming. The watchdog's
	// silence windows start at Arm, so arming belongs after every step that can
	// take long: armed earlier, a slow database or reconciliation would spend the
	// supervisor loop's window before the loop exists.
	probez.MarkStarted()

	dog.Arm()

	// Step 8: construction and listener binding of tasks.
	tasks := taskgroup.New()
	tasks.Add(taskgroup.SignalTask())
	tasks.Add(supervisor.Task(withdrawReadiness))
	tasks.Add(sweep.Task())

	// Step 9: probez.MarkReady() immediately before the root taskgroup runs.
	// After every local check has passed and the supervisor exists,
	// deliberately: readiness never precedes what it vouches for. An unpaired
	// or reconnecting signer stays ready from here on — readiness is
	// withdrawn only by the shutdown sequence or by a process-terminal local
	// invariant, both of which end the process.
	probez.MarkReady()

	err = bootstrap.RunTasks(ctx, tasks)
	if err != nil {
		return werr.Wrapf(err, "running signer")
	}

	return nil
}
