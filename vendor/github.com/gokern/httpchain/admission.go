package httpchain

import (
	"context"
	"fmt"
	"net/http"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// The instrument names. active_requests is OpenTelemetry's own, with the two
// attributes its semantic convention requires; nothing conventional counts
// refusals, so shed_requests is this package's.
const (
	activeRequestsMetric = "http.server.active_requests"
	shedRequestsMetric   = "http.server.shed_requests"
)

// Admission works on at most limit requests at once and refuses the rest at
// once, never queueing them: a refused request is handed to refuse, and the
// rest of the chain does not see it. What refuse writes (status, headers such
// as Retry-After, body) is the service's own answer.
//
// It records two instruments on meter, each with the attributes
// http.request.method (a method outside the standard nine is _OTHER) and
// url.scheme: the up-down counter http.server.active_requests for requests in
// work, and the counter http.server.shed_requests for refusals.
//
// A limit below one, a nil meter or a nil refuse is [ErrInvalidConfig]. A
// service that admits nothing would look like one that works: every request
// would get the same refusal an overloaded service sends.
func Admission(limit int, meter metric.Meter, refuse http.Handler) (Middleware, error) {
	if limit < 1 || meter == nil || refuse == nil {
		return nil, fmt.Errorf(
			"%w: admission needs a limit of at least 1 (got %d), a meter and a refusal handler",
			ErrInvalidConfig,
			limit,
		)
	}

	active, err := meter.Int64UpDownCounter(activeRequestsMetric,
		metric.WithUnit("{request}"),
		metric.WithDescription("Number of active HTTP server requests."))
	if err != nil {
		return nil, fmt.Errorf("httpchain: create %s: %w", activeRequestsMetric, err)
	}

	shed, err := meter.Int64Counter(
		shedRequestsMetric,
		metric.WithUnit("{request}"),
		metric.WithDescription(
			"HTTP server requests refused at the in-flight limit, before any work started.",
		),
	)
	if err != nil {
		return nil, fmt.Errorf("httpchain: create %s: %w", shedRequestsMetric, err)
	}

	labels := newLabels()
	slots := make(chan struct{}, limit)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attrs := labels.pair(r.Method)[scheme(r)]

			select {
			case slots <- struct{}{}:
			default:
				shed.Add(r.Context(), 1, attrs)
				refuse.ServeHTTP(w, r)

				return
			}

			active.Add(r.Context(), 1, attrs)

			defer leave(r.Context(), active, attrs, slots)

			next.ServeHTTP(w, r)
		})
	}, nil
}

// leave ends one admitted request: it gives the slot back and counts it out.
func leave(
	ctx context.Context,
	active metric.Int64UpDownCounter,
	attrs metric.MeasurementOption,
	slots <-chan struct{},
) {
	active.Add(ctx, -1, attrs)
	<-slots
}

// labels holds the attribute options of every (method, scheme) pair, built
// once: a request line carries any token a client likes, so the method label
// is drawn from a closed set, and nothing is allocated per request.
type labels struct {
	byMethod map[string][2]metric.MeasurementOption
	other    [2]metric.MeasurementOption
}

func newLabels() labels {
	pair := func(method string) [2]metric.MeasurementOption {
		return [2]metric.MeasurementOption{
			metric.WithAttributeSet(attribute.NewSet(
				attribute.String(
					"http.request.method",
					method,
				),
				attribute.String("url.scheme", "http"),
			)),
			metric.WithAttributeSet(attribute.NewSet(
				attribute.String(
					"http.request.method",
					method,
				),
				attribute.String("url.scheme", "https"),
			)),
		}
	}

	known := []string{
		http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace,
	}

	byMethod := make(map[string][2]metric.MeasurementOption, len(known))
	for _, method := range known {
		byMethod[method] = pair(method)
	}

	return labels{byMethod: byMethod, other: pair(otherMethod)}
}

func (l labels) pair(method string) [2]metric.MeasurementOption {
	pair, ok := l.byMethod[method]
	if !ok {
		return l.other
	}

	return pair
}

// scheme is the index into a label pair: 1 for https, 0 for http. It
// describes this hop, so a server behind a TLS-terminating edge reports http.
func scheme(r *http.Request) int {
	if r.TLS != nil {
		return 1
	}

	return 0
}
