//nolint:testpackage // shares the package of the mapping tests in this directory.
package hubclient

import (
	"testing"

	"go.uber.org/goleak"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m, goleak.Cleanup(pgtest.Stop))
}
