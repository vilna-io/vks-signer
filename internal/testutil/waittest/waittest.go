// Package waittest is the one generic channel-vs-deadline read both the transport
// and the workers test suites share: take one value from a helper's channel,
// or fail the test when the window closes, so a call that never came fails
// the test instead of hanging it.
//
// The window is the caller's on purpose: each suite keeps its own patience
// constant at the call site, and this package never becomes a second place a
// timeout is tuned.
package waittest

import (
	"testing"
	"time"
)

// Within reads one value from recorded, failing the test with message if the
// window closes first.
func Within[T any](t *testing.T, recorded <-chan T, within time.Duration, message string) T {
	t.Helper()

	select {
	case value := <-recorded:
		return value
	case <-time.After(within):
		t.Fatal(message)

		var zero T

		return zero
	}
}
