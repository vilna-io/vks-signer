//nolint:testpackage // shares the package of the white-box tests in this directory.
package bootstrap

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"

	"github.com/vilna-io/vks-signer/internal/report"
)

// The process logger is JSON on stderr with a timestamp, the level it was handed,
// the trace ids of the span a line is written under and the fields a caller put on
// its context, and the line report.Error writes carries the error under the
// `error` key.
//
//nolint:paralleltest // replaces os.Stderr, the global logger and the global level.
func TestInitLoggerWritesJSONOnStderrWithTheCorrelationHooks(t *testing.T) {
	reader, writer, err := os.Pipe()
	require.NoError(t, err)

	previousStderr, previousLogger, previousLevel := os.Stderr, log.Logger, zerolog.GlobalLevel()
	os.Stderr = writer

	t.Cleanup(func() {
		os.Stderr, log.Logger = previousStderr, previousLogger
		zerolog.SetGlobalLevel(previousLevel)
	})

	InitLogger(zerolog.InfoLevel)

	spanContext := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		SpanID:  trace.SpanID{1, 2, 3, 4, 5, 6, 7, 8},
	})
	ctx := report.WithField(trace.ContextWithSpanContext(t.Context(), spanContext), "method", "GET")

	log.Debug().Msg("below the level")
	report.Error(ctx, io.ErrUnexpectedEOF, "an error that ends here")
	require.NoError(t, writer.Close())

	var out bytes.Buffer

	_, err = io.Copy(&out, reader)
	require.NoError(t, err)

	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	require.Len(t, lines, 1, "the debug line is below the level")

	var line map[string]any
	require.NoError(t, json.Unmarshal(lines[0], &line))
	require.Equal(t, "error", line["level"])
	require.Equal(t, "unexpected EOF", line["error"])
	require.Equal(t, "an error that ends here", line["message"])
	require.Equal(t, "GET", line["method"])
	require.Equal(t, "0102030405060708090a0b0c0d0e0f10", line["trace_id"])
	require.Equal(t, "0102030405060708", line["span_id"])
	require.Contains(t, line, "time")
}
