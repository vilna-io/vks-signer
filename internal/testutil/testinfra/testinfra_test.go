//nolint:testpackage // the harness body is unexported on purpose: Main exits the process.
package testinfra

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestTeardownsRunInReverseBeforeTheLeakCheckAndOnFailure(t *testing.T) {
	t.Parallel()

	var order []string

	h := &harness{}
	Teardown(func() { order = append(order, "first") })(h)
	Teardown(func() { order = append(order, "second") })(h)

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
