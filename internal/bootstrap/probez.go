package bootstrap

import (
	"context"
	"time"

	"github.com/gokern/probez"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
)

// probezShutdownTimeout bounds the probe server's own close so a wedged
// listener never holds process exit open.
const probezShutdownTimeout = 5 * time.Second

// InitProbez starts the health-probe server on port. Call it immediately after
// loading configuration, before anything slower can hang without the startup
// probe ever answering.
//
// The server's own lines go through the process logger (newSlogLogger), so they
// are JSON like every other line and the process writes no start line of its own.
//
// The bind failure is returned rather than panicked on: a port already in use
// is an ordinary startup failure, reported the same way every other bootstrap
// step reports one.
func InitProbez(port int, opts ...probez.Option) error {
	err := probez.Start(port, append([]probez.Option{probez.WithLogger(newSlogLogger())}, opts...)...)
	if err != nil {
		return werr.Wrapf(err, "starting the health probe server")
	}

	return nil
}

// ShutdownProbez transitions the probes to draining and stops their server,
// bounded so a stalled close never hangs shutdown. It is deferred by the
// entrypoint, which makes it the LAST thing to run: readiness itself is
// withdrawn earlier, by the HTTP task's interrupt, where it can still change
// what a caller sees.
func ShutdownProbez() {
	probez.Shutdown()

	ctx, cancel := context.WithTimeout(context.Background(), probezShutdownTimeout)
	defer cancel()

	err := probez.Close(ctx)
	if err != nil {
		log.Warn().Err(err).Dur("timeout", probezShutdownTimeout).Msg("health probe shutdown timed out, abandoning")
	}
}
