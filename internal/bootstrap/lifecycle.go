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

// RecoverInto converts a panic below an entrypoint into its named error result.
func RecoverInto(target *error) {
	p := panics.Recover(recover())
	if p != nil {
		*target = p
	}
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

	sig, ok := signalOnly(err)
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

// signalOnly returns a signal only when every branch of err is signal-shaped.
func signalOnly(err error) (os.Signal, bool) {
	joined, ok := err.(interface{ Unwrap() []error })
	if ok {
		var found os.Signal

		for _, branch := range joined.Unwrap() {
			sig, branchOK := signalOnly(branch)
			if !branchOK {
				return nil, false
			}

			found = sig
		}

		return found, found != nil
	}

	next := errors.Unwrap(err)
	if next != nil {
		return signalOnly(next)
	}

	return taskgroup.SignalFromError(err)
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
