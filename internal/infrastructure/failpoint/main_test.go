package failpoint_test

import (
	"testing"

	"go.uber.org/goleak"
)

// TestMain carries the goroutine-leak barrier every test package owes.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
