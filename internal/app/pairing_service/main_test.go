package pairing_service_test

import (
	"testing"

	"go.uber.org/goleak"
)

// TestMain arms the goroutine-leak barrier every test package carries

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
