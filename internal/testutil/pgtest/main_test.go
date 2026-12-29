package pgtest_test

import (
	"context"
	"os"
	"testing"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this binary's PostgreSQL provider.
var postgresServer = pgtest.Postgres("../../../database/postgres/migrations", pgtest.WithShared())

// unstartedVariable makes TestMain start no provider. Only the child process
// TestCloneBeforeStartNamesTheMissingStart runs sets it: the property it shows
// is what a test binary without a started provider does.
const unstartedVariable = "PGTEST_TEST_UNSTARTED"

// unstarted is a provider with nothing to start.
type unstarted struct{}

func (unstarted) Start(context.Context) (func(context.Context) error, error) {
	return func(context.Context) error { return nil }, nil
}

func provider() testinfra.Provider {
	if os.Getenv(unstartedVariable) != "" { // testinfra:allow the switch of the child process, not an address
		return unstarted{}
	}

	return postgresServer
}

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Start(provider()))
}
