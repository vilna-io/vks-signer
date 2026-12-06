//nolint:testpackage // the harness body is unexported on purpose: Main exits the process.
package testinfra

import (
	"bytes"
	"errors"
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
