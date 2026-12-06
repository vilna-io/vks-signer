package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

// The tests run twice, and the first run's goroutines are never checked
// against a clean start.
func TestMain(m *testing.M) {
	_ = m.Run()
	goleak.VerifyTestMain(m)
}
