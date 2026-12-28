//nolint:testpackage // the harness body is unexported on purpose: Main exits the process.
package testinfra

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

var errStop = errors.New("container did not stop")

// record is a teardown step that notes its name and returns err.
func record(order *[]string, name string, err error) func() error {
	return func() error {
		*order = append(*order, name)

		return err
	}
}

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestTeardownsRunInReverseBeforeTheLeakCheckAndOnFailure(t *testing.T) {
	t.Parallel()

	var order []string

	h := &harness{}
	Teardown(record(&order, "first", nil))(h)
	Teardown(record(&order, "second", nil))(h)

	var stderr bytes.Buffer

	code := h.run(func() int { return 3 }, &stderr)

	require.Equal(t, 3, code, "a red run keeps its own code")
	require.Equal(t, []string{"second", "first"}, order)
	require.Empty(t, stderr.String())
}

func TestALeakedGoroutineFailsAGreenRun(t *testing.T) {
	t.Parallel()

	stop := make(chan struct{})
	started := make(chan struct{})

	go func() {
		close(started)
		<-stop
	}()

	<-started

	h := &harness{}

	var stderr bytes.Buffer

	code := h.run(func() int { return 0 }, &stderr)
	close(stop)

	require.Equal(t, 1, code)
	require.Contains(t, stderr.String(), "goleak")
}

func TestAFailedTeardownFailsAGreenRunBeforeTheLeakCheck(t *testing.T) {
	t.Parallel()

	stop := make(chan struct{})
	started := make(chan struct{})

	go func() {
		close(started)
		<-stop
	}()

	<-started

	var order []string

	h := &harness{}
	Teardown(record(&order, "first", nil))(h)
	Teardown(record(&order, "second", errStop))(h)

	var stderr bytes.Buffer

	code := h.run(func() int { return 0 }, &stderr)
	close(stop)

	require.Equal(t, 1, code)
	require.Equal(t, []string{"second", "first"}, order, "a failed step does not skip the others")
	require.Contains(t, stderr.String(), "teardown: container did not stop")
	require.NotContains(t, stderr.String(), "goleak", "the leak check is skipped after a failed release")
}

func TestAFailedTeardownKeepsARedRunsOwnCode(t *testing.T) {
	t.Parallel()

	h := &harness{}
	Teardown(record(new([]string), "only", errStop))(h)

	var stderr bytes.Buffer

	code := h.run(func() int { return 3 }, &stderr)

	require.Equal(t, 3, code)
	require.Contains(t, stderr.String(), "teardown: container did not stop")
}

var errStart = errors.New("container did not start")

// recordedProvider notes its start and its stop in order, and fails its start
// with err when err is set. A failed start still hands back its stop, as a
// provider whose container exists but whose set-up failed does.
type recordedProvider struct {
	order *[]string
	name  string
	err   error
}

func (p recordedProvider) Start(context.Context) (func(context.Context) error, error) {
	*p.order = append(*p.order, "start "+p.name)

	stop := func(context.Context) error {
		*p.order = append(*p.order, "stop "+p.name)

		return nil
	}

	return stop, p.err
}

func TestProvidersStartBeforeTheTestsAndStopInReverseAfterThem(t *testing.T) {
	t.Parallel()

	var order []string

	h := &harness{}
	Start(recordedProvider{order: &order, name: "first", err: nil})(h)
	Teardown(record(&order, "teardown", nil))(h)
	Start(recordedProvider{order: &order, name: "second", err: nil})(h)

	var stderr bytes.Buffer

	// The run's code is not read: a sibling test's goroutine may be alive
	// when this run's leak check looks.
	h.run(func() int {
		order = append(order, "tests")

		return 0
	}, &stderr)

	require.Equal(t, []string{
		"start first", "start second", "tests", "stop second", "teardown", "stop first",
	}, order)
}

func TestAFailedStartEndsTheRunBeforeTheTests(t *testing.T) {
	t.Parallel()

	var order []string

	h := &harness{}
	Start(recordedProvider{order: &order, name: "first", err: nil})(h)
	Start(recordedProvider{order: &order, name: "second", err: errStart})(h)
	Start(recordedProvider{order: &order, name: "third", err: nil})(h)
	Teardown(record(&order, "teardown", nil))(h)

	var stderr bytes.Buffer

	code := h.run(func() int {
		order = append(order, "tests")

		return 0
	}, &stderr)

	require.Equal(t, 1, code)
	require.Equal(t, []string{
		"start first", "start second", "teardown", "stop second", "stop first",
	}, order, "no test runs and no later provider starts; what started is stopped")
	require.Contains(t, stderr.String(), "container did not start")
}

// The variable is the process's own, so the test cannot share the process
// with another that reads it.
func TestTheSessionVariableIsFreshBeforeTheFirstProviderStarts(t *testing.T) {
	t.Setenv(sessionVariable, "inherited")

	var seen string

	h := &harness{}
	Start(providerFunc(func(context.Context) (func(context.Context) error, error) {
		seen = os.Getenv(sessionVariable) // testinfra:allow the variable under test, not an address

		return func(context.Context) error { return nil }, nil
	}))(h)

	var stderr bytes.Buffer

	h.run(func() int { return 0 }, &stderr)

	require.NotEmpty(t, seen)
	require.NotEqual(t, "inherited", seen, "each test binary is a testcontainers session of its own")
}

type providerFunc func(context.Context) (func(context.Context) error, error)

func (f providerFunc) Start(ctx context.Context) (func(context.Context) error, error) { return f(ctx) }
