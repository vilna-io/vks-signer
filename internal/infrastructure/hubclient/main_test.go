//nolint:testpackage // shares the package of the mapping tests in this directory.
package hubclient

import (
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
