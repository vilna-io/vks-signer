// Package testinfra is the TestMain body of a test package that owns resources
// outliving a single test: a database container, an error-reporting worker.
//
// goleak.VerifyTestMain inspects goroutines right after the tests, so a
// resource released in a goleak cleanup hook is released after the barrier has
// looked, or not at all when a hook is skipped. Main orders the three steps
// explicitly: run the tests, release every resource, then look for leaks, and
// it exits with the first failing result. A release step that fails turns a
// green run red, as a failed stop does in the shared gokit harness.
package testinfra

import (
	"fmt"
	"io"
	"os"
	"slices"
	"testing"

	"go.uber.org/goleak"
)

// Option configures Main.
type Option func(*harness)

// Teardown registers a release step. Steps run after the tests and before the
// leak check, in reverse order of registration, so a resource declared first
// is released last. A step runs whether or not the tests passed, and a step
// that fails does not stop the others: every error is printed, and on a green
// run the first failure makes the exit code 1 before the leak check, which
// would only report what the failed release left behind.
func Teardown(step func() error) Option {
	return func(h *harness) { h.teardowns = append(h.teardowns, step) }
}

// IgnoreLeaks adds goleak options, for goroutines a third-party library keeps
// by design after its resource is released. Each use needs a reason beside it.
func IgnoreLeaks(options ...goleak.Option) Option {
	return func(h *harness) { h.leakOptions = append(h.leakOptions, options...) }
}

type harness struct {
	teardowns   []func() error
	leakOptions []goleak.Option
}

// Main runs the package's tests, releases its resources, checks for leaked
// goroutines and exits the process. It is the whole body of TestMain:
//
//	func TestMain(m *testing.M) {
//		testinfra.Main(m, testinfra.Teardown(pgtest.Stop))
//	}
func Main(m *testing.M, options ...Option) {
	h := &harness{teardowns: nil, leakOptions: nil}
	for _, option := range options {
		option(h)
	}

	//nolint:revive // Main IS the TestMain body, the one place outside main() os.Exit belongs
	os.Exit(h.run(m.Run, os.Stderr))
}

// run is Main's body. A red run keeps its own code and skips the leak check,
// which would only report what the failure left behind.
func (h *harness) run(runTests func() int, stderr io.Writer) int {
	code := runTests()
	released := true

	for _, step := range slices.Backward(h.teardowns) {
		err := step()
		if err != nil {
			released = false

			_, _ = fmt.Fprintln(stderr, "teardown:", err)
		}
	}

	if code != 0 {
		return code
	}

	if !released {
		return 1
	}

	err := goleak.Find(h.leakOptions...)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "goleak:", err)

		return 1
	}

	return 0
}
