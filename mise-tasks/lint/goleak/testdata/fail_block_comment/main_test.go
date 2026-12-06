package fixture

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	/*
		goleak.VerifyTestMain(m)
		testinfra.Main(m)
	*/
	os.Exit(m.Run())
}
