package api_test

import (
	"testing"

	"github.com/getsentry/sentry-go"
	"go.uber.org/goleak"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// TestMain arms the goroutine-leak barrier every test package carries

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m, goleak.Cleanup(func(code int) {
		closeReporter(code)
		pgtest.Stop(code)
	}))
}

// closeReporter closes the stock error-reporting worker after the tests and
// before leak inspection.
func closeReporter(int) {
	if client := sentry.CurrentHub().Client(); client != nil {
		client.Close()
	}
}
