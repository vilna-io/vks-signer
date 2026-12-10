package httpchain

import (
	"context"
	"reflect"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/embedded"
)

// withheldErrorText is the exception message [TypeOnlyErrors] records in place
// of an error's text.
const withheldErrorText = "error text withheld"

// TypeOnlyErrors wraps a tracer provider so that the spans of its tracers record
// the type of an error and never its text.
//
// A generated server (ogen, for one) calls Span.RecordError for every request
// it fails to decode, and the text of such an error quotes what the client sent:
// a byte of a secret field, a whole malformed URL with its credentials, an
// unbounded discriminator. The error handler answers the client with fixed text,
// but the span event is written separately and keeps the original. A trace
// backend, and any collector between the process and it, then holds client input.
//
// RecordError on a span from the returned provider writes the standard
// "exception" event with exception.type, derived from the error exactly as the
// OpenTelemetry SDK derives it, and the fixed exception.message
// "error text withheld". Event attributes and the timestamp given as options are
// kept; a stack trace is not recorded. Everything else is passed through
// unchanged: the span status and its description (a caller must keep it fixed),
// attributes, events and links. A nil error records nothing, as in the SDK.
//
// The wrapper also replaces the span stored in the context returned by Start, so
// code that reaches the span through [trace.SpanFromContext] is covered too.
// Pass the wrapped provider wherever the provider is handed to a server, a
// client or a hand-made tracer.
//
//nolint:ireturn // the OpenTelemetry API type is the contract.
func TypeOnlyErrors(
	provider trace.TracerProvider,
) trace.TracerProvider {
	return &typeOnlyProvider{TracerProvider: nil, inner: provider}
}

// The embedded marker interfaces carry no state; they only seal the types
// against the OpenTelemetry API's forward-compatibility rule, so they stay nil.
type typeOnlyProvider struct {
	embedded.TracerProvider

	inner trace.TracerProvider
}

//nolint:ireturn // implements trace.TracerProvider.
func (p *typeOnlyProvider) Tracer(
	name string,
	opts ...trace.TracerOption,
) trace.Tracer {
	return &typeOnlyTracer{Tracer: nil, provider: p, inner: p.inner.Tracer(name, opts...)}
}

type typeOnlyTracer struct {
	embedded.Tracer

	provider *typeOnlyProvider
	inner    trace.Tracer
}

//nolint:ireturn,spancheck // interface method; the caller ends the span it receives.
func (t *typeOnlyTracer) Start(
	ctx context.Context,
	name string,
	opts ...trace.SpanStartOption,
) (context.Context, trace.Span) {
	ctx, span := t.inner.Start(ctx, name, opts...)
	wrapped := &typeOnlySpan{Span: span, provider: t.provider}

	return trace.ContextWithSpan(ctx, wrapped), wrapped
}

type typeOnlySpan struct {
	trace.Span

	provider trace.TracerProvider
}

// TracerProvider returns the wrapping provider, not the wrapped one, so a
// caller that reaches the provider through a span and starts another tracer
// from it stays covered.
//
//nolint:ireturn // implements trace.Span.
func (s *typeOnlySpan) TracerProvider() trace.TracerProvider {
	return s.provider
}

func (s *typeOnlySpan) RecordError(err error, opts ...trace.EventOption) {
	if err == nil || !s.IsRecording() {
		return
	}

	config := trace.NewEventConfig(opts...)
	attrs := append([]attribute.KeyValue{
		attribute.String("exception.type", errorType(err)),
		attribute.String("exception.message", withheldErrorText),
	}, config.Attributes()...)

	eventOpts := []trace.EventOption{trace.WithAttributes(attrs...)}
	if ts := config.Timestamp(); !ts.IsZero() {
		eventOpts = append(eventOpts, trace.WithTimestamp(ts))
	}

	s.AddEvent("exception", eventOpts...)
}

// errorType names the type of err the way the OpenTelemetry SDK does for
// exception.type: package path and name for a defined type, the type's string
// form otherwise (a pointer, for instance, reads "*pkg.Name").
func errorType(err error) string {
	typ := reflect.TypeOf(err)
	if pkg, name := typ.PkgPath(), typ.Name(); pkg != "" && name != "" {
		return pkg + "." + name
	}

	return typ.String()
}
