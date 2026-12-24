package transferservice

import (
	"context"

	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// Admitted is what admitting a frame came to, as a test compares it across
// the two doors.
type Admitted struct {
	Try     *transfer.Try
	Signed  artifacts.RestoreRefusal
	Silent  transfer.Reason
	Refusal *transfer.Refusal
}

// Admit runs the admission both doors share, as the request door reaches it.
func Admit(ctx context.Context, t *Transfers, a Admission) (Admitted, error) {
	result, err := t.admit(ctx, a)

	return Admitted{Try: result.try, Signed: result.signed, Silent: result.silent, Refusal: result.refusal}, err
}
