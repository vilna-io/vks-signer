package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	if os.Getenv("LEAKS") != "" {
		goleak.VerifyTestMain(m)
	}
	os.Exit(m.Run())
}
