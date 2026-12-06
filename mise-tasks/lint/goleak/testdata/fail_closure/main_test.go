package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	verify := func() { goleak.VerifyTestMain(m) }
	_ = verify
	os.Exit(m.Run())
}
