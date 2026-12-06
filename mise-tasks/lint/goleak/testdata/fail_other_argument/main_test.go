package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

var other *testing.M

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(other)
	os.Exit(m.Run())
}
