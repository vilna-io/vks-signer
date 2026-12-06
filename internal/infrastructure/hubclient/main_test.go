//nolint:testpackage // shares the package of the mapping tests in this directory.
package hubclient

import (
	"testing"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(pgtest.Stop))
}
