package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	panic("setup")
	goleak.VerifyTestMain(m)
}
