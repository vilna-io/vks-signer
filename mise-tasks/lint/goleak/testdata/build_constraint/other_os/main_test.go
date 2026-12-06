//go:build plan9

package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

// The only barrier is behind a constraint the host does not satisfy.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
