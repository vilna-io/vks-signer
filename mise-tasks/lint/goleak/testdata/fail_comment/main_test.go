package fixture

import (
	"os"
	"testing"

	_ "go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	// goleak.VerifyTestMain(m)
	os.Exit(m.Run())
}
