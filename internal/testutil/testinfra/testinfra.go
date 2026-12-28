// Package testinfra is the TestMain body of a test package that owns resources
// outliving a single test: a database container, an error-reporting worker.
//
// goleak.VerifyTestMain inspects goroutines right after the tests, so a
// resource released in a goleak cleanup hook is released after the barrier has
// looked, or not at all when a hook is skipped. Main orders the steps
// explicitly: start every provider, run the tests, release every resource,
// then look for leaks, and it exits with the first failing result. A start or
// a release step that fails turns a green run red.
package testinfra

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"go.uber.org/goleak"
)

// sessionVariable is the variable testcontainers-go reads its session identity
// from. It is named here as a string so this package reads no configuration of
// its own: it only writes.
const sessionVariable = "TESTCONTAINERS_SESSION_ID"

// startTimeout bounds one provider's start. go test's -timeout is armed only
// inside m.Run, so nothing else stops a provider that never answers; an image
// pull on a slow link is the longest legitimate wait.
const startTimeout = 3 * time.Minute

// stopTimeout bounds one provider's stop, such as removing a container.
const stopTimeout = 30 * time.Second

// Provider is a resource the tests of one binary share: started once before
// the tests, stopped after them. The stop it returns is non-nil as soon as
// there is something to release, including when a later step of the start
// failed.
type Provider interface {
	Start(ctx context.Context) (stop func(context.Context) error, err error)
}

// Option configures Main.
type Option func(*harness)

// Start registers a provider. Providers start in order of registration before
// the tests; the first one that fails ends the run with code 1 before any test
// runs and before any later provider starts. Its stop and the stops of the
// providers before it run with the release steps.
func Start(p Provider) Option {
	return func(h *harness) { h.steps = append(h.steps, step{provider: p, teardown: nil}) }
}

// Teardown registers a release step. Steps run after the tests and before the
// leak check, in reverse order of registration together with the providers'
// stops, so a resource declared first is released last. A step runs whether or
// not the tests passed, and a step that fails does not stop the others: every
// error is printed, and on a green run the first failure makes the exit code 1
// before the leak check, which would only report what the failed release left
// behind.
func Teardown(release func() error) Option {
	return func(h *harness) { h.steps = append(h.steps, step{provider: nil, teardown: release}) }
}

// step is one registration: a provider to start, or a release step.
type step struct {
	provider Provider
	teardown func() error
}

type harness struct {
	steps []step
}

// Main runs the package's tests between its providers' start and its
// resources' release, checks for leaked goroutines and exits the process. It
// is the whole body of TestMain:
//
//	var database = pgtest.Postgres("../../database/postgres/migrations")
//
//	func TestMain(m *testing.M) {
//		testinfra.Main(m, testinfra.Start(database))
//	}
//
// It parses the test flags before any provider starts, so a provider can read
// them, for example -test.parallel.
func Main(m *testing.M, options ...Option) {
	h := &harness{steps: nil}
	for _, option := range options {
		option(h)
	}

	//nolint:revive // deep-exit: Main IS the TestMain body, and m.Run would parse the same flags first
	flag.Parse()

	//nolint:revive // Main IS the TestMain body, the one place outside main() os.Exit belongs
	os.Exit(h.run(m.Run, os.Stderr))
}

// run is Main's body. A red run keeps its own code and skips the leak check,
// which would only report what the failure left behind.
func (h *harness) run(runTests func() int, stderr io.Writer) int {
	// Each test binary is its own testcontainers session and owns its reaper.
	// Binaries of one `go test ./...` run otherwise share one session derived
	// from the parent process, and racing to create or find that reaper fails
	// packages for reasons that look like flakes.
	err := os.Setenv(sessionVariable, "test-"+uuid.NewString())
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "start:", err)

		return 1
	}

	releases, started := h.start(stderr)

	code := 1
	if started {
		code = runTests()
	}

	released := true

	for _, release := range slices.Backward(releases) {
		releaseErr := release()
		if releaseErr != nil {
			released = false

			_, _ = fmt.Fprintln(stderr, "teardown:", releaseErr)
		}
	}

	if code != 0 {
		return code
	}

	if !released {
		return 1
	}

	err = goleak.Find()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "goleak:", err)

		return 1
	}

	return 0
}

// start starts the providers in order and returns every release step in order
// of registration: the release steps, and the stops of the providers that
// started. After a failed start no further provider starts.
func (h *harness) start(stderr io.Writer) ([]func() error, bool) {
	releases := make([]func() error, 0, len(h.steps))
	started := true

	for _, registration := range h.steps {
		if registration.provider == nil {
			releases = append(releases, registration.teardown)

			continue
		}

		if !started {
			continue
		}

		stop, err := startProvider(registration.provider)
		if stop != nil {
			releases = append(releases, stop)
		}

		if err != nil {
			started = false

			_, _ = fmt.Fprintln(stderr, "start:", err)
		}
	}

	return releases, started
}

// startProvider starts p within startTimeout and returns its stop bounded by
// stopTimeout, or nil when p has nothing to stop.
func startProvider(p Provider) (func() error, error) {
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()

	stop, err := p.Start(ctx)

	var release func() error
	if stop != nil {
		release = func() error {
			stopContext, stopCancel := context.WithTimeout(context.Background(), stopTimeout)
			defer stopCancel()

			return stop(stopContext)
		}
	}

	if err != nil {
		return release, werr.Wrapf(err, "start a provider")
	}

	return release, nil
}
