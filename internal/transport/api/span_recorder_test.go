package api_test

import (
	"context"
	"fmt"
	"sync"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

// spanEvent is one event a recorded span carries.
type spanEvent struct {
	name  string
	attrs map[string]string
}

// recordedSpan is the part of an SDK span the span-text pin reads: what
// RecordError and SetStatus wrote. RecordError mirrors the SDK's `exception`
// event (the type and the message of the error).
type recordedSpan struct {
	tracenoop.Span

	mu     sync.Mutex
	events []spanEvent
	code   codes.Code
	desc   string
}

func (*recordedSpan) IsRecording() bool { return true }

func (s *recordedSpan) RecordError(err error, _ ...trace.EventOption) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.events = append(s.events, spanEvent{name: "exception", attrs: map[string]string{
		"exception.type":    fmt.Sprintf("%T", err),
		"exception.message": err.Error(),
	}})
}

// AddEvent records the event the way the SDK's span stores it, attributes
// rendered as text. The type-only wrapper writes the exception event through
// here, not through RecordError.
func (s *recordedSpan) AddEvent(name string, opts ...trace.EventOption) {
	config := trace.NewEventConfig(opts...)
	attrs := map[string]string{}

	for _, attribute := range config.Attributes() {
		attrs[string(attribute.Key)] = attribute.Value.String()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.events = append(s.events, spanEvent{name: name, attrs: attrs})
}

func (s *recordedSpan) SetStatus(code codes.Code, description string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.code, s.desc = code, description
}

// spanSink collects every span a recordingProvider started.
type spanSink struct {
	mu    sync.Mutex
	spans []*recordedSpan
}

// withEvents answers the spans on which an error was recorded.
func (k *spanSink) withEvents() []*recordedSpan {
	k.mu.Lock()
	defer k.mu.Unlock()

	var out []*recordedSpan

	for _, span := range k.spans {
		span.mu.Lock()
		if len(span.events) > 0 {
			out = append(out, span)
		}
		span.mu.Unlock()
	}

	return out
}

// recordingProvider is a trace.TracerProvider without the SDK.
type recordingProvider struct {
	tracenoop.TracerProvider

	sink *spanSink
}

func (p recordingProvider) Tracer(string, ...trace.TracerOption) trace.Tracer {
	return recordingTracer{sink: p.sink}
}

type recordingTracer struct {
	tracenoop.Tracer

	sink *spanSink
}

func (t recordingTracer) Start(
	ctx context.Context,
	_ string,
	_ ...trace.SpanStartOption,
) (context.Context, trace.Span) {
	span := new(recordedSpan)

	t.sink.mu.Lock()
	t.sink.spans = append(t.sink.spans, span)
	t.sink.mu.Unlock()

	return trace.ContextWithSpan(ctx, span), span
}
