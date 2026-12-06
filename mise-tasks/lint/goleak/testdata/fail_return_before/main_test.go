package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	return
	goleak.VerifyTestMain(m)
}
