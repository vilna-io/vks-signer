package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

// Runs the tests and exits on a flag, so the barrier runs only sometimes.
func TestMain(m *testing.M) {
	if os.Getenv("NO_LEAK_CHECK") != "" {
		os.Exit(m.Run())
	}
	goleak.VerifyTestMain(m)
}
