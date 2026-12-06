package fixture

import (
	"fmt"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	fmt.Println("goleak.VerifyTestMain(m)", `testinfra.Main(m)`)
	os.Exit(m.Run())
}
