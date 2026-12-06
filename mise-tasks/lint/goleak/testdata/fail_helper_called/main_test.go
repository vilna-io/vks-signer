package fixture

import (
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	verify(m)
}

// The barrier one call away is not accepted: whether verify still reaches it
// is a question about another function, and the check reads TestMain alone.
func verify(m *testing.M) {
	goleak.VerifyTestMain(m)
}
