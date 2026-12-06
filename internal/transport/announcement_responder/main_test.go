package announcement_responder_test

import (
	"testing"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(pgtest.Stop))
}
