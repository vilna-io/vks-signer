package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

// os.Exit taken as a value: the call below is an identifier, not os.Exit.
func TestMain(m *testing.M) {
	exit := os.Exit
	exit(m.Run())
	goleak.VerifyTestMain(m)
}
