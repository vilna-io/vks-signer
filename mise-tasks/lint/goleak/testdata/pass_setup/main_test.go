package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

// Setup before the barrier is fine, and so is a return inside a function
// literal: it leaves the literal, not TestMain.
func TestMain(m *testing.M) {
	_ = os.Setenv("FIXTURE", "1")
	check := func() error { return nil }
	_ = check()
	goleak.VerifyTestMain(m)
}
