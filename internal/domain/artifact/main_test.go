package artifact_test

import (
	"testing"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// TestMain releases the database the successor tests' world runs on, then
// arms the goroutine-leak barrier every test package carries.
func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(pgtest.Stop))
}
