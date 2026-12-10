package report

import (
	"context"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace"
)

type fieldsKey struct{}

type field struct {
	key   string
	value any
}

// WithField returns a context whose log lines written with it (Ctx on the event)
// carry key=value, once the ContextFields hook is installed. The report does not
// carry it: a field on the context is for the line, and a reporter receives only
// the trace ids and the call site's text.
func WithField(ctx context.Context, key string, value any) context.Context {
	var next []field
	if prev, ok := ctx.Value(fieldsKey{}).([]field); ok {
		next = append(make([]field, 0, len(prev)+1), prev...)
	} else {
		next = make([]field, 0, 1)
	}

	if at := slices.IndexFunc(next, func(f field) bool { return f.key == key }); at >= 0 {
		next[at] = field{key: key, value: value}

		return context.WithValue(ctx, fieldsKey{}, next)
	}

	return context.WithValue(ctx, fieldsKey{}, append(next, field{key: key, value: value}))
}

// ContextFields is the zerolog hook that writes the fields WithField attached to
// the event's context.
type ContextFields struct{}

// Run implements zerolog.Hook.
func (ContextFields) Run(event *zerolog.Event, _ zerolog.Level, _ string) {
	fields, ok := event.GetCtx().Value(fieldsKey{}).([]field)
	if !ok {
		return
	}

	for _, entry := range fields {
		switch typed := entry.value.(type) {
		case time.Duration:
			event.Dur(entry.key, typed)
		case time.Time:
			event.Time(entry.key, typed)
		case error:
			event.AnErr(entry.key, typed)
		default:
			event.Any(entry.key, typed)
		}
	}
}

// TraceContext is the zerolog hook that writes trace_id and span_id when the
// event's context carries a valid span context, so a log line and the span it was
// written under can be joined.
type TraceContext struct{}

// Run implements zerolog.Hook.
func (TraceContext) Run(event *zerolog.Event, _ zerolog.Level, _ string) {
	spanCtx := trace.SpanContextFromContext(event.GetCtx())
	if !spanCtx.IsValid() {
		return
	}

	event.
		Str("trace_id", spanCtx.TraceID().String()).
		Str("span_id", spanCtx.SpanID().String())
}
