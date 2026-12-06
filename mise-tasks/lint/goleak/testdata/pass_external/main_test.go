package fixture_test

import (
	"testing"

	"go.uber.org/goleak"
)

// The barrier lives in the external test package; both compile into one
// test binary, so the directory passes.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
