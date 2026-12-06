package fixture

import (
	"testing"
)

type checker struct{}

func (checker) VerifyTestMain(*testing.M) {}

// goleak here is a local variable, not the package: the call is not the barrier.
var goleak checker

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
