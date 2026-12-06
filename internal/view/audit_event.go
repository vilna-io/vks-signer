package view

import (
	"time"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
)

// AuditActor is unsigned attribution visible only through the owner audit projection.
type AuditActor struct {
	Kind          string
	UserID        *uuid.UUID
	LoginSnapshot *string
}

// AuditEvent is one link of the append-only chain as a manager sees it. The
// canonical bytes and the identity signature over them are storage: what the
// contract publishes is the chain's hashes, which is what makes an event
// verifiable without republishing what it signed.
type AuditEvent struct {
	Actor             AuditActor
	AuditEventID      uuid.UUID
	SignerID          uuid.UUID
	VaultID           *uuid.UUID
	AccountID         *uuid.UUID
	Sequence          int64
	EventType         string
	EventPayloadHash  string
	PreviousEventHash string
	CanonicalHash     string
	CreatedAt         time.Time
}

// NewAuditEvent projects a stored audit event. The chain head has no
// predecessor, and that emptiness is a value, not a missing field.
func NewAuditEvent(value *audit.Event) AuditEvent {
	kind := value.ActorKind
	if kind == "" {
		kind = audit.ActorHistoricalUnknown
	}
	actor := AuditActor{Kind: string(kind), UserID: nil, LoginSnapshot: nil}
	if value.Actor != nil {
		userID := value.Actor.UserID.UUID()
		login := value.Actor.LoginSnapshot
		actor.UserID = &userID
		actor.LoginSnapshot = &login
	}
	projection := AuditEvent{
		Actor:             actor,
		AuditEventID:      value.EventID.UUID(),
		SignerID:          value.SignerID.UUID(),
		VaultID:           uuidPtrFrom(value.VaultID),
		AccountID:         uuidPtrFrom(value.AccountID),
		Sequence:          value.Sequence,
		EventType:         value.EventType,
		EventPayloadHash:  value.EventPayloadHash,
		PreviousEventHash: "",
		CanonicalHash:     value.CanonicalHash,
		CreatedAt:         value.CreatedAt,
	}

	if value.PreviousEventHash != nil {
		projection.PreviousEventHash = *value.PreviousEventHash
	}

	return projection
}

// uuidPtrFrom lifts an optional typed identifier into an optional plain UUID.
// A nil in is a nil out: the projection keeps "not about a vault" and "about
// an unknown vault" distinguishable exactly as the stored event does.
func uuidPtrFrom[T interface{ UUID() uuid.UUID }](value *T) *uuid.UUID {
	if value == nil {
		return nil
	}

	result := (*value).UUID()

	return &result
}

// NewAuditEvents projects a page of audit events in storage order.
func NewAuditEvents(values []*audit.Event) []AuditEvent {
	projections := make([]AuditEvent, len(values))
	for index, value := range values {
		projections[index] = NewAuditEvent(value)
	}

	return projections
}
