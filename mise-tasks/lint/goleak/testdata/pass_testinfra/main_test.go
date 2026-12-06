package fixture_test

import (
	"testing"

	"example.com/gokit/testinfra"
)

func TestMain(m *testing.M) {
	testinfra.Main(m,
		testinfra.Teardown(func() {}),
	)
}
