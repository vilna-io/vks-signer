package fixture_test

import (
	"testing"

	"example.com/acme/service/internal/testinfra"
)

func TestMain(m *testing.M) {
	testinfra.Main(m)
}
