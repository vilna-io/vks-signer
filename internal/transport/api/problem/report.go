package problem

import (
	"context"
	"errors"

	"github.com/vilna-io/vks-signer/internal/report"
)

// reportUnclassified reports an error nothing classified, once, at the place it
// is answered as this service's own defect: one structured error line and one
// report. A request that ended on its own terms (its budget expired or its
// caller left) is a bound working as designed and is not reported; a catalog
// sentinel is a public outcome and never reaches here.
//
// The capture owns its metadata and attaches no request, headers, query or
// body: the response never carries the error's text, and neither does anything
// that identifies the caller.
func reportUnclassified(ctx context.Context, err error) {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return
	}

	report.Error(ctx, err, "unclassified request failure")
}
