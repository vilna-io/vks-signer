package fixture

import (
	stdtesting "testing"

	leak "go.uber.org/goleak"
)

// The parameter is not called m, and both imports are renamed: the check
// follows the names this file binds, not the usual spelling.
func TestMain(tm *stdtesting.M) {
	leak.VerifyTestMain(tm, leak.IgnoreCurrent())
}
