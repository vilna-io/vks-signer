package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

// verify carries the barrier, but nothing makes it TestMain: the go command
// never calls it, so the package runs without one.
func verify(m *testing.M) {
	goleak.VerifyTestMain(m)
}
