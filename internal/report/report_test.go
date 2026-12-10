package report_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"

	"github.com/vilna-io/vks-signer/internal/report"
)

// The line is the record that survives every other failure, so it is written
// first and whether or not a reporter exists; the reporter gets the original error
// value and the call site's text, and the fields on the context stay on the line.
//
//nolint:paralleltest // swaps the global logger and the global reporter.
func TestErrorLogsThenForwardsTheOriginalValue(t *testing.T) {
	var out bytes.Buffer

	previous := log.Logger
	log.Logger = zerolog.New(&out).Hook(report.TraceContext{}, report.ContextFields{})

	t.Cleanup(func() {
		log.Logger = previous

		report.Register(nil)
	})

	failure := errors.New("the failure")
	ctx := report.WithField(t.Context(), "method", "GET")

	report.Error(ctx, failure, "no reporter yet")
	require.JSONEq(
		t,
		`{"level":"error","error":"the failure","method":"GET","message":"no reporter yet"}`,
		out.String(),
	)

	var (
		gotErr error
		gotMsg string
		calls  int
	)

	report.Register(func(_ context.Context, err error, msg string) {
		calls++
		gotErr, gotMsg = err, msg
	})
	out.Reset()

	report.Error(ctx, failure, "with reporter")

	require.Equal(t, 1, calls)
	require.Same(t, failure, gotErr, "the reporter gets the value, not its rendering")
	require.Equal(t, "with reporter", gotMsg)
	require.Contains(t, out.String(), `"message":"with reporter"`)
}

// trace_id and span_id are written only for a valid span context, both together.
func TestTraceContextHookWritesBothIdsOrNeither(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	logger := zerolog.New(&out).Hook(report.TraceContext{})
	spanContext := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		SpanID:  trace.SpanID{1, 2, 3, 4, 5, 6, 7, 8},
	})

	logger.Info().Ctx(trace.ContextWithSpanContext(t.Context(), spanContext)).Msg("traced")
	logger.Info().Ctx(t.Context()).Msg("untraced")

	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	require.Len(t, lines, 2)
	require.JSONEq(
		t,
		`{"level":"info","trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"0102030405060708","message":"traced"}`,
		string(lines[0]),
	)
	require.JSONEq(t, `{"level":"info","message":"untraced"}`, string(lines[1]))
}

// A field set twice keeps the later value in its original position, and a derived
// context never changes its parent's.
func TestWithFieldReplacesAndDoesNotMutateTheParent(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	logger := zerolog.New(&out).Hook(report.ContextFields{})
	parent := report.WithField(t.Context(), "method", "GET")
	child := report.WithField(parent, "method", "POST")

	logger.Info().Ctx(parent).Msg("parent")
	logger.Info().Ctx(child).Msg("child")

	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	require.JSONEq(t, `{"level":"info","method":"GET","message":"parent"}`, string(lines[0]))
	require.JSONEq(t, `{"level":"info","method":"POST","message":"child"}`, string(lines[1]))
}
