package bootstrap

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/appinfo"
	"github.com/vilna-io/vks-signer/internal/config"
)

const reporterHTTPTimeout = 5 * time.Second

var errReporterDestination = errors.New("invalid error reporting destination")

// InitReporter configures the operator's optional asynchronous error destination.
func InitReporter(cfg config.ReporterConfig, binaryName string) error {
	if cfg.DSN == "" {
		sentry.CurrentHub().BindClient(nil)
		log.Info().Str("environment", cfg.Environment).Msg("error reporting disabled: no destination configured")

		return nil
	}
	info := appinfo.Current()
	//nolint:exhaustruct_v5 // retain SDK defaults for error-only reporting
	err := sentry.Init(sentry.ClientOptions{
		Dsn:         cfg.DSN,
		Environment: cfg.Environment,
		Release:     info.Version,
		Tags:        map[string]string{"binary": binaryName, "commit": info.Commit, "build_time": info.BuildTime},
		HTTPClient:  &http.Client{Timeout: reporterHTTPTimeout},
		// The stock legacy async transport closes without a second blocking drain.
		// Keep the process exit budget at the existing five-second flush.
		DisableTelemetryBuffer: true,
		Debug:                  true,
		DebugWriter:            reporterDiagnostics{logger: log.Logger},
		BeforeSend:             prepareReport,
	})
	if err != nil {
		// SDK parse errors can contain the supplied destination credential.
		return errReporterDestination
	}
	log.Info().Str("environment", cfg.Environment).Msg("error reporting enabled")

	return nil
}

// prepareReport retains diagnostic error values and native []uintptr panic stacks.
// No request or user is attached at either owned capture boundary.
func prepareReport(event *sentry.Event, _ *sentry.EventHint) *sentry.Event {
	event.Request = nil
	event.User = sentry.User{} //nolint:exhaustruct_v5 // remove all identity fields
	event.ServerName = ""

	return event
}

// reporterDiagnostics keeps its initialization logger after asynchronous Close.
// It never forwards SDK payloads, URLs or credentials to logs.
type reporterDiagnostics struct{ logger zerolog.Logger }

func (diagnostics reporterDiagnostics) Write(data []byte) (int, error) {
	text := string(data)
	if strings.Contains(text, "issue with sending") || strings.Contains(text, "Failed to") ||
		strings.Contains(text, "Could not encode") || strings.Contains(text, "buffer being full") ||
		strings.Contains(text, "Too many requests") || strings.Contains(text, "failed with") ||
		strings.Contains(text, "failed because") ||
		strings.Contains(text, "Unexpected status code") || strings.Contains(text, "HTTP request failed") {
		diagnostics.logger.Warn().Msg("error reporter delivery failed or queue full")
	}

	return len(data), nil
}
