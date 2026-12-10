package bootstrap

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.opentelemetry.io/otel/trace"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/config"
	"github.com/vilna-io/vks-signer/internal/report"
)

const reporterHTTPTimeout = 5 * time.Second

var errReporterDestination = errors.New("invalid error reporting destination")

// InitReporter configures the operator's optional asynchronous error destination.
//
// Two ways to say "no destination", and the second one is not obvious. An empty
// DSN is the plain case. A zero sample rate is the case the client gets backwards:
// its own documentation calls 0.0 "a historical special case ... treated as if it
// was 1.0", so passing it through would send every report to an operator who asked
// for none, which is why SENTRY_SAMPLE_RATE accepts 0 and this branch gives it its
// plain meaning.
//
// The bridge report.Error forwards to is registered whether or not a destination
// was ever named, and that costs nothing: it resolves the client off the hub at
// report time, so with nothing bound a report finds no client and returns. The log
// line is written first and unconditionally, so a deployment with no destination
// still has every error in its stream.
func InitReporter(cfg config.ReporterConfig, binaryName string) error {
	report.Register(reportError)

	if cfg.SampleRate == 0 || cfg.DSN.Reveal() == "" {
		sentry.CurrentHub().BindClient(nil)
		log.Warn().Str("environment", cfg.Environment).Msg("error reporting disabled: no destination configured")

		return nil
	}

	err := sentry.Init(clientOptions(cfg, binaryName))
	if err != nil {
		// SDK parse errors can contain the supplied destination credential.
		return werr.Wrap(errReporterDestination)
	}

	log.Info().
		Str("environment", cfg.Environment).
		Float64("sample_rate", cfg.SampleRate).
		Msg("error reporting enabled")

	return nil
}

// clientOptions is the whole option set the client is built with, in one function
// so that what it leaves out is a test and not a reading of a diff:
// TestClientOptionsAreTheCanonicalSet compares it with the expected set field by
// field.
func clientOptions(cfg config.ReporterConfig, binaryName string) sentry.ClientOptions {
	info := appinfo.Current()

	return sentry.ClientOptions{
		Dsn:         cfg.DSN.Reveal(),
		Environment: cfg.Environment,
		Release:     info.Version,
		Tags:        map[string]string{"binary": binaryName, "commit": info.Commit, "build_time": info.BuildTime},
		SampleRate:  cfg.SampleRate,
		HTTPClient:  &http.Client{Timeout: reporterHTTPTimeout},
		// The stock legacy async transport closes without a second blocking drain.
		// Keep the process exit budget at the existing five-second flush.
		DisableTelemetryBuffer: true,
		// The client's own diagnostics are the only signal of a delivery failure
		// from a binary an operator runs on their own host; the writer below
		// forwards one fixed Warn line and never a payload.
		Debug:       true,
		DebugWriter: reporterDiagnostics{logger: log.Logger},
		// The one edit: the host name of an operator-run binary is the operator's
		// and not the error tracker's to see. It changes no error value.
		BeforeSend: clearServerName,
		// Tracing is OpenTelemetry's here, exported over OTLP to a collector the
		// operator names. A second tracing pipeline inside this client would sample
		// independently of that one.
		EnableTracing: false,
	}
}

// clearServerName removes the reporting host's name from an event. Nothing
// attaches a request or a user at the boundaries this process reports from, so
// this is the only field left to clear.
func clearServerName(event *sentry.Event, _ *sentry.EventHint) *sentry.Event {
	event.ServerName = ""

	return event
}

// reportError is the bridge report.Error forwards to: one report per call, tagged
// with the span the call site was standing in and carrying the call site's text.
//
// The hub is cloned per call, and that is what makes one process-wide registration
// safe to hand to every goroutine in the service: the SDK's own package-level
// CaptureException files against sentry.CurrentHub(), whose scope is shared by the
// whole process, and two goroutines decorating it interleave. A clone has the same
// client and a private scope.
func reportError(ctx context.Context, err error, msg string) {
	hub := sentry.CurrentHub().Clone()
	scope := hub.Scope()

	// The correlation pair, from the same span the log line's hook reads. Only when
	// the span context is valid, and only both together: half a correlation is a tag
	// nothing can join on.
	spanCtx := trace.SpanContextFromContext(ctx)
	if spanCtx.IsValid() {
		scope.SetTag("trace_id", spanCtx.TraceID().String())
		scope.SetTag("span_id", spanCtx.SpanID().String())
	}

	// The message is the sentence the log line carries; the report's own title is
	// the error. Context rather than a tag: something a human reads, not something a
	// query groups by.
	scope.SetContext("report", sentry.Context{"message": msg})

	// The client's answer is deliberately dropped: the log line report.Error already
	// wrote, unconditionally and first, is the record that survives a full buffer or
	// a rate limit.
	hub.CaptureException(err)
}

// reporterDiagnostics keeps its initialization logger after asynchronous Close.
// It never forwards SDK payloads, URLs or credentials to logs.
type reporterDiagnostics struct{ logger zerolog.Logger }

func (r reporterDiagnostics) Write(data []byte) (int, error) {
	text := string(data)
	if strings.Contains(text, "issue with sending") || strings.Contains(text, "Failed to") ||
		strings.Contains(text, "Could not encode") || strings.Contains(text, "buffer being full") ||
		strings.Contains(text, "Too many requests") || strings.Contains(text, "failed with") ||
		strings.Contains(text, "failed because") ||
		strings.Contains(text, "Unexpected status code") || strings.Contains(text, "HTTP request failed") {
		r.logger.Warn().Msg("error reporter delivery failed or queue full")
	}

	return len(data), nil
}
