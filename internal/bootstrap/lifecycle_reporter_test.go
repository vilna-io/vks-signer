//nolint:testpackage // exercises the exit decision core with the stock global reporter.
package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/secret"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
)

//nolint:paralleltest // owns process-wide reporter configuration and process signals.
func TestReportShutdownDeliversFailureBeforeFlushReturns(t *testing.T) {
	cases := []struct {
		name    string
		outcome func(*testing.T) error
		failure bool
		message string
		absent  string
	}{
		{name: "clean", outcome: func(*testing.T) error { return nil }},
		{name: "signal", outcome: reporterSignalOutcome},
		{
			name:    "failure",
			outcome: func(*testing.T) error { return errors.New("configured failure") },
			failure: true,
			message: "configured failure",
		},
		{
			name:    "panic",
			outcome: reporterPanicOutcome,
			failure: true,
			message: "panic: string",
			absent:  "configured panic",
		},
		{name: "cleanup", outcome: reporterCleanupOutcome, failure: true, message: "configured cleanup failure"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			deliveries := configureReporterSink(t)
			require.Equal(t, test.failure, reportShutdown(test.outcome(t)))
			if !test.failure {
				require.Empty(t, deliveries)

				return
			}
			require.Len(t, deliveries, 1, "capture must reach the real sink before the exit funnel returns")
			delivery := <-deliveries
			require.NoError(t, delivery.err)
			require.Contains(t, string(delivery.body), test.message)

			if test.absent != "" {
				require.NotContains(t, string(delivery.body), test.absent, "a panic's value is never reported")
			}

			var event map[string]any
			require.NoError(t, json.Unmarshal(bytes.Split(delivery.body, []byte("\n"))[2], &event))
			data := event
			require.Equal(t, "staging", data["environment"])
			custom, ok := data["tags"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, "signer", custom["binary"])
			require.Equal(t, "none", custom["commit"])
			require.Equal(t, "unknown", custom["build_time"])

			contexts, ok := data["contexts"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, map[string]any{"message": "process finished with error"}, contexts["report"])

			require.Empty(t, data["server_name"], "the reporting host's name is cleared")
		})
	}
}

func reporterSignalOutcome(t *testing.T) error {
	t.Helper()

	return runUntilSignal(t, func(ctx context.Context) error {
		<-ctx.Done()

		return nil
	})
}

func reporterCleanupOutcome(t *testing.T) error {
	t.Helper()

	return runUntilSignal(t, func(ctx context.Context) error {
		<-ctx.Done()

		return nil
	}, func(error) error { return errors.New("configured cleanup failure") })
}

func reporterPanicOutcome(t *testing.T) error {
	t.Helper()

	return runUntilSignal(t, func(ctx context.Context) error {
		<-ctx.Done()

		panic("configured panic")
	})
}

type reporterDelivery struct {
	body []byte
	err  error
}

func configureReporterSink(t *testing.T) <-chan reporterDelivery {
	t.Helper()
	deliveries := make(chan reporterDelivery, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		deliveries <- reporterDelivery{body: body, err: err}
		w.WriteHeader(http.StatusOK)
	}))
	require.NoError(t, InitReporter(
		config.ReporterConfig{
			DSN:         secret.Value(server.URL[:7] + "fixture@" + server.URL[7:] + "/1"),
			Environment: "staging",
			SampleRate:  1,
		},
		"signer",
	))
	client := sentry.CurrentHub().Client()
	t.Cleanup(func() {
		client.Close()
		sentry.CurrentHub().BindClient(nil)
		server.Close()
	})

	return deliveries
}
