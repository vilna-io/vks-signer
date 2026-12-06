package fixture

import (
	"log"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	if false {
		log.Panicf("x")
	}
	goleak.VerifyTestMain(m)
}
