package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

var code int

// No use of m, but os.Exit is still named before the barrier.
func TestMain(m *testing.M) {
	exit := os.Exit
	exit(code)
	goleak.VerifyTestMain(m)
}
