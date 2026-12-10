package report

import (
	"context"
	"sync/atomic"

	"github.com/rs/zerolog/log"
)

// Reporter receives every error passed to Error, after its log line is written.
// The error is the original value, not its rendering.
type Reporter func(ctx context.Context, err error, msg string)

// reporter holds the function registered by Register. Atomic because Register
// writes during startup while Error reads from any goroutine; a nil pointer means
// no reporter.
//
//nolint:gochecknoglobals // mirrors zerolog/log.Logger: the reporter has to live where Error can find it.
var reporter atomic.Pointer[Reporter]

// Register installs fn as the process's reporter; nil removes it.
func Register(fn Reporter) {
	if fn == nil {
		reporter.Store(nil)

		return
	}

	reporter.Store(&fn)
}

// Error logs err at Error level with msg and forwards (ctx, err, msg) to the
// registered reporter. Without a reporter it only logs.
//
// The log line comes first and is unconditional: it is the record that survives a
// reporter that is absent, full or unreachable. The context is what makes the two
// records joinable: the line gets trace_id and span_id from the TraceContext hook,
// and the reporter tags its report with the same span. A call site with no context
// of its own passes context.Background(), which costs the correlation pair and
// nothing else.
//
// msg is a fixed text the call site writes as a literal.
func Error(ctx context.Context, err error, msg string) {
	//lint:log-text pass-through: every caller passes a literal text
	log.Error().Ctx(ctx).Err(err).Msg(msg)

	if fn := reporter.Load(); fn != nil {
		(*fn)(ctx, err, msg)
	}
}
