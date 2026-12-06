package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

type suite struct{}

func (suite) TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
