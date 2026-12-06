package fixture

import (
	"log"
	"os"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	if _, err := os.Stat("fixture"); err != nil {
		log.Fatalf("setup: %v", err)
	}
	goleak.VerifyTestMain(m)
}
