package problem

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/report"
)

// reportUnclassified reports an error nothing classified, once, at the place it
// is answered as this service's own defect: one structured error line and one
// report. A request context stop never reaches here: ResolveDefault classifies it first
// (the expired budget is reported there, a departed caller is not); a catalog
// sentinel is a public outcome and never reaches here.
//
// The capture owns its metadata and attaches no request, headers, query or
// body: the response never carries the error's text, and neither does anything
// that identifies the caller.
func reportUnclassified(ctx context.Context, err error) {
	report.Error(ctx, err, "unclassified request failure")
}
