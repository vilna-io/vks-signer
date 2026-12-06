package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

// The barrier is appended after the old body; os.Exit ends the process first.
func TestMain(m *testing.M) {
	os.Exit(m.Run())
	goleak.VerifyTestMain(m)
}
