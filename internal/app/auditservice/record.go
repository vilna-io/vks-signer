package auditservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
)

// Records persists audit evidence that has no successful state transition,
// such as an identifier reused with different bytes.
//
// Append participates in the caller's Manager.Do transaction. Records opens a
// transaction for evidence that must survive rejection of the incoming claim.
type Records struct {
	manager RecordManager
	service *Service
}

// RecordManager is the transaction boundary one standalone append needs. It is
// separate from this package's read-only Manager because that one deliberately
// offers only a consistent read.
type RecordManager interface {
	Do(ctx context.Context, fn func(ctx context.Context) error) error
}

func NewRecords(manager RecordManager, service *Service) *Records {
	return &Records{manager: manager, service: service}
}

// Record appends one link of the append-only chain in a transaction of its
// own.
func (r *Records) Record(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) error {
	err := r.manager.Do(ctx, func(ctx context.Context) error {
		_, appendErr := r.service.Append(ctx, subject, eventType, payloadHash, occurredAt)

		return appendErr
	})
	if err != nil {
		return werr.Wrapf(err, "recording an audit event")
	}

	return nil
}
