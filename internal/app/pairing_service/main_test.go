package pairing_service_test

import (
	"testing"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// TestMain arms the goroutine-leak barrier every test package carries

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(pgtest.Stop))
}
