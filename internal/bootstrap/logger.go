package bootstrap

import (
	"os"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/report"
)

// InitLogger configures the process-wide logger once the log level is known:
// JSON on stderr with a timestamp, the level everything below this line is
// measured against, the trace correlation and the context fields every line
// carries. The identity of the emitting binary is already on the build-info banner
// and is the deployment's to attach to a line, not this call's to repeat on every
// one of them.
//
// It is one call because the logger is rebuilt from the options it is handed.
func InitLogger(level zerolog.Level) {
	zerolog.SetGlobalLevel(level)

	log.Logger = zerolog.New(os.Stderr).With().Timestamp().Logger().
		Hook(report.TraceContext{}, report.ContextFields{})
}
