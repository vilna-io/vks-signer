package fixture

import (
	"os"
	"testing"

	"go.uber.org/goleak"
)

// A function literal that exits the process still counts: it is called here.
func TestMain(m *testing.M) {
	func() { os.Exit(m.Run()) }()
	goleak.VerifyTestMain(m)
}
