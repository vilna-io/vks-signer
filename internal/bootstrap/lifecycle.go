package bootstrap

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/panics"
	"github.com/gokern/taskgroup"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/appinfo"
)

const reporterFlushTimeout = 5 * time.Second

// LogBuildInfo records the binary and build identity before startup can fail.
func LogBuildInfo(binary string) {
	info := appinfo.Current()
	log.Info().
		Str("binary", binary).
		Str("version", info.Version).
		Str("commit", info.Commit).
		Str("build_time", info.BuildTime).
		Msg("starting " + info.Name)
}

// RecoverInto contains a panic raised anywhere below it and writes it to target,
// which is an entrypoint's named return. Deferred as the first statement of
// Run, it is what turns a panic during composition into the error the exit
// funnel classifies, rather than a stack on stderr and an exit code nothing
// chose.
//
// It exists because the primitive it wraps cannot be deferred directly: the
// recover builtin returns a value only when called by the deferred function
// itself, so panics.Recover has to be handed that value from inside one. This
// function is that deferred function, which is the whole of its body — and the
// two ways to break it are both silent, which is why they are named here rather
// than left to a reader to rediscover. Moving the recover call one frame deeper,
// into a closure or a shared helper, makes it return nil: the panic keeps
// unwinding and every process behaves as if this defer were absent. Dropping the
// nil check writes a typed-nil pointer into a non-nil error interface, so every
// clean run reports a failure.
//
// Nothing wraps the panic. A panic already carries the frames between the site
// that raised it and the point of containment, and Run is the second of those,
// not the first — a wrap here would name the containment and push the site down
// a line. Whoever renders it says where it happened; werr finds it with
// panics.As wherever it ends up, joined or wrapped.
//
// It writes only what a panic adds. A clean run leaves target alone, and a
// target that already holds an error — a cleanup defer joined its failure
// there while the panic was unwinding — keeps it: this function is the first
// defer of Run and therefore runs last, so assigning over the target would
// discard exactly the error the cleanup reported. The two are joined instead,
// and both stay findable. A lone panic writes the panic itself, so the shape
// the funnel classifies does not change when nothing else went wrong.
func RecoverInto(target *error) {
	p := panics.Recover(recover())
	if p == nil {
		return
	}

	if *target == nil {
		*target = p

		return
	}

	*target = errors.Join(*target, p)
}

// Exit is the single process-exit funnel.
func Exit(err error) {
	if reportShutdown(err) {
		os.Exit(1) //nolint:revive // the one sanctioned non-zero process exit.
	}
}

func reportShutdown(err error) bool {
	defer flushReporter()

	if err == nil {
		log.Info().Msg("process finished cleanly")

		return false
	}

	sig, ok := taskgroup.SignalOnly(err)
	if ok {
		log.Info().Str("signal", sig.String()).Msg("process stopped on signal")

		return false
	}

	reportError(context.Background(), err, "process finished with error")

	return true
}

// reportError is the minimal reporter bridge needed by the exit funnel: the
// durable log record is written first, then the currently configured reporter
// receives the original error value.
func reportError(ctx context.Context, err error, msg string) {
	log.Error().Ctx(ctx).Err(err).Msg(msg)

	hub := sentry.CurrentHub().Clone()
	hub.Scope().SetContext("report", sentry.Context{"message": msg})
	hub.CaptureException(err)
}

// flushReporter bounds delivery before closing SDK workers at process exit.
func flushReporter() {
	client := sentry.CurrentHub().Client()
	if client == nil {
		return
	}
	if !client.Flush(reporterFlushTimeout) {
		log.Warn().Msg("error reporter flush timed out")
	}
	client.Close()
}
