package api_test

import (
	"testing"

	"github.com/getsentry/sentry-go"
	"go.uber.org/goleak"
)

// TestMain arms the goroutine-leak barrier every test package carries

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(reporterTestMain{M: m})
}

type reporterTestMain struct{ *testing.M }

func (m reporterTestMain) Run() int {
	code := m.M.Run()
	if client := sentry.CurrentHub().Client(); client != nil {
		client.Close()
	}

	return code
}
