package bootstrap

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/config"
)

// forceCloseGrace bounds how long the task waits for handlers to unwind after
// the drain deadline has already expired and their connections have been
// severed. It is a bound on a wait that should be immediate — every request
// context is cancelled and every connection is closed before it starts — and
// anything still running past it is not something this process can stop.
const forceCloseGrace = 500 * time.Millisecond

// writeMargin is how much longer the socket's write window runs than the
// request's own budget: headroom for encoding the response and pushing it to
// the client after the handler is done. WriteTimeout
// covers the handler and the write together — for HTTP/1 it is reset only
// when a new request's header is read — so setting it equal to the budget
// would already have expired by the time that budget's own answer is ready.
const writeMargin = 2 * time.Second

// longestRequest is how long one request may legitimately occupy this
// server: its own per-request budget, enforced through r.Context() by the
// request-timeout middleware, plus the headroom for writing the answer that
// budget produced. It is the one place WriteTimeout is spelled, so no
// configured value can contradict the budget it must outlast.
func longestRequest(requestTimeout time.Duration) time.Duration {
	return requestTimeout + writeMargin
}

// WarnIfDrainCutsRequests warns when shutdown can interrupt a permitted request.
// Do not adjust either budget automatically: the orchestrator's termination grace
// period is an external constraint the operator must coordinate with both.
func WarnIfDrainCutsRequests(requestTimeout, shutdownTimeout time.Duration) {
	longest := longestRequest(requestTimeout)
	if shutdownTimeout >= longest {
		return
	}

	log.Warn().
		Dur("shutdown_timeout", shutdownTimeout).
		Dur("request_timeout", requestTimeout).
		Dur("longest_request", longest).
		Msg("graceful shutdown is shorter than a request's own budget; a deploy will cut " +
			"requests still inside the time they were promised — raise SIGNER_API_SHUTDOWN_TIMEOUT " +
			"(and check it still fits the orchestrator's grace period) or lower API_HTTP_REQUEST_TIMEOUT")
}

// NewHTTPServer derives WriteTimeout from the request budget plus write headroom
// so the socket remains open long enough to send the response. Other timeouts
// come from configuration; an explicit IdleTimeout avoids an implicit fallback.
//
// The two fields net/http defaults acceptably are left alone: ReadHeaderTimeout
// falls back to ReadTimeout, and MaxHeaderBytes is already 1 MiB.
func NewHTTPServer(handler http.Handler, cfg config.SignerAPIConfig, requestTimeout time.Duration) *http.Server {
	return &http.Server{
		Addr:         cfg.Address,
		Handler:      handler,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: longestRequest(requestTimeout),
		IdleTimeout:  cfg.IdleTimeout,
	}
}

// HTTPServerTask binds server's listener and wraps it into a task, returning
// the address actually bound — which is how a caller configured with port 0
// learns what it got, without a second bind to discover it.
//
// Execute blocks for the server's whole life and returns as soon as the
// listener closes — it does not itself wait for the drain. What guarantees no
// handler outlives the task is the task group: taskgroup.Run runs every Interrupt
// to completion before it returns, and the Interrupt below drains, then
// cancels every request context, closes the connections and waits
// forceCloseGrace for the handlers. Handlers are abandoned only after that
// grace expires. This matters because the task group runs a caller's deferred
// cleanup — a closed pool, a zeroized key custodian — the moment Run returns.
//
// Interrupt runs withdraw, waits routingDelay for that withdrawal to be
// observed, and then drains under shutdownTimeout. The order is the reverse of
// the obvious one, and that is the point:
// readiness is withdrawn while the server is still accepting, because closing
// the listener the instant the process is signalled refuses connections that
// are still being routed to it.
//
// withdraw is the caller's, not this package's, because what has to be
// withdrawn differs per process: the API withdraws both its probe readiness
// and the state its own /status projection reports.
//
// The listener is bound here, synchronously, rather than inside Execute. The
// caller marks readiness after this returns, so a probe can never say ready
// for a port that is not yet — or never will be — bound: a bind failure is
// this function's error, before readiness was ever claimed.
func HTTPServerTask(
	name string,
	server *http.Server,
	shutdownTimeout time.Duration,
	routingDelay time.Duration,
	withdraw func(),
) (taskgroup.Task, net.Addr, error) {
	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(context.Background(), "tcp", server.Addr)
	if err != nil {
		return taskgroup.Task{}, nil, werr.Wrapf(err, "listening for %s on %s", name, server.Addr)
	}

	// Every request runs under handlerContext and inside handlers: the first
	// is how a handler learns the process is going away — net/http's own
	// Shutdown never cancels a request context — and the second is how this
	// task learns the last one has returned.
	//
	// The cancellation is deliberately not left to the forced close alone.
	// net/http does cancel a request context when its connection closes, so
	// Close would produce the same outcome for an ordinary handler; saying it
	// here makes the unwind an ordered step of the stop sequence rather than a
	// side effect of an implementation detail, and it reaches work a handler
	// started from its own context but has not finished writing.
	handlerContext, unwindHandlers := context.WithCancel(context.Background())
	handlers := new(sync.WaitGroup)

	server.BaseContext = func(net.Listener) context.Context { return handlerContext }
	server.Handler = trackHandlers(server.Handler, handlers)

	drain := serverDrain{
		name:            name,
		server:          server,
		shutdownTimeout: shutdownTimeout,
		routingDelay:    routingDelay,
		withdraw:        withdraw,
		unwind:          unwindHandlers,
		handlers:        handlers,
	}

	task := taskgroup.NewTask(func(_ context.Context) error {
		log.Info().Str("service", name).Str("address", listener.Addr().String()).Msg("http server serving")

		serveErr := server.Serve(listener)

		// No wait for the drain here, deliberately. Serve returns the moment
		// the listener closes, with handlers possibly still running — but the
		// task group runs every Interrupt to completion before Run returns,
		// and the drain below is an Interrupt. A second synchronisation would
		// duplicate that guarantee and no test could tell it apart.
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return werr.Wrapf(serveErr, "serving %s", name)
		}

		return nil
	}).Interrupt(drain.interrupt)

	return task, listener.Addr(), nil
}

// serverDrain is the interrupt half of the task: everything the stop sequence
// needs, gathered so the sequence itself reads as one list of steps.
type serverDrain struct {
	name            string
	server          *http.Server
	shutdownTimeout time.Duration
	routingDelay    time.Duration
	withdraw        func()
	unwind          context.CancelFunc
	handlers        *sync.WaitGroup
}

// interrupt withdraws readiness, spends the routing delay still accepting,
// drains under the configured ceiling and — only if that ceiling expires —
// forces the remaining requests to end.
func (d serverDrain) interrupt(_ error) {
	defer d.unwind()

	d.withdraw()

	log.Info().Str("service", d.name).Dur("delay", d.routingDelay).
		Msg("http server draining: readiness withdrawn, still accepting")

	time.Sleep(d.routingDelay)

	shutdownContext, cancel := context.WithTimeout(context.Background(), d.shutdownTimeout)
	defer cancel()

	shutdownErr := d.server.Shutdown(shutdownContext)
	if shutdownErr == nil {
		log.Info().Str("service", d.name).Msg("http server shutdown complete")

		return
	}

	// Shutdown stopped waiting; it did not stop the requests. Left here, they
	// would outlive the task group and reach a process whose pool is closed
	// and whose key custody is zeroized. Cancel their contexts, sever the
	// connections, and give them a bounded moment to return.
	log.Warn().Err(shutdownErr).Str("service", d.name).Dur("timeout", d.shutdownTimeout).
		Msg("http server drain timed out, forcing close")

	d.unwind()

	closeErr := d.server.Close()
	if closeErr != nil {
		log.Warn().Err(closeErr).Str("service", d.name).Msg("http server close failed")
	}

	if !waitBounded(d.handlers, forceCloseGrace) {
		// The process is exiting either way: a handler that ignores both a
		// cancelled context and a closed connection is a warning, never an
		// error that would outrank why the task group is stopping.
		log.Warn().Str("service", d.name).Dur("grace", forceCloseGrace).
			Msg("http handlers still running after a forced close, abandoning")
	}
}

// trackHandlers counts the requests in flight so the task can wait for them.
//
// A nil handler is net/http's own documented shape for "serve DefaultServeMux",
// and this wrapper is installed before Serve ever reads the field — so the
// fallback is spelled here rather than left to panic on the first request.
func trackHandlers(next http.Handler, handlers *sync.WaitGroup) http.Handler {
	tracked := next
	if tracked == nil {
		tracked = http.DefaultServeMux
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()

		tracked.ServeHTTP(w, r)
	})
}

// waitBounded reports whether handlers finished inside bound.
func waitBounded(handlers *sync.WaitGroup, bound time.Duration) bool {
	finished := make(chan struct{})

	go func() {
		handlers.Wait()
		close(finished)
	}()

	select {
	case <-finished:
		return true
	case <-time.After(bound):
		return false
	}
}
