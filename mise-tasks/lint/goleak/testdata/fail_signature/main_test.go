package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

// Not the go command's TestMain: the parameter is a *testing.T, so this is an
// ordinary test that happens to be called TestMain.
func TestMain(t *testing.T) {
	goleak.VerifyNone(t)
}
