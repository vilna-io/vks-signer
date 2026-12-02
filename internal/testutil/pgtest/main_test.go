package pgtest_test

import (
	"testing"

	"go.uber.org/goleak"
)

// TestMain enables goroutine-leak detection for this package.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
