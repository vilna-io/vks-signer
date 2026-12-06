package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

// The _plan9 suffix limits the file to plan9, so on the host it is not compiled.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
