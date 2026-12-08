package view

import (
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
)

// AuditActorView is unsigned attribution visible only through the owner audit projection.
type AuditActorView struct {
	Kind          string
	UserID        null.Null[uuid.UUID]
	LoginSnapshot null.Null[string]
}

// AuditEventView is one link of the append-only chain as a manager sees it. The
// canonical bytes and the identity signature over them are storage: what the
// contract publishes is the chain's hashes, which is what makes an event
// verifiable without republishing what it signed.
type AuditEventView struct {
	Actor             AuditActorView
	AuditEventID      uuid.UUID
	SignerID          uuid.UUID
	VaultID           null.Null[uuid.UUID]
	AccountID         null.Null[uuid.UUID]
	Sequence          int64
	EventType         string
	EventPayloadHash  string
	PreviousEventHash string
	CanonicalHash     string
	CreatedAt         time.Time
}

// ToAuditEventView projects a stored audit event. The chain head has no
// predecessor, and that emptiness is a value, not a missing field.
func ToAuditEventView(value *audit.Event) AuditEventView {
	kind := value.ActorKind
	if kind == "" {
		kind = audit.ActorKindHistoricalUnknown
	}
	actor := AuditActorView{Kind: string(kind), UserID: null.Null[uuid.UUID]{}, LoginSnapshot: null.Null[string]{}}
	if value.Actor != nil {
		userID := value.Actor.UserID.UUID()
		login := value.Actor.LoginSnapshot
		actor.UserID = null.From(userID)
		actor.LoginSnapshot = null.From(login)
	}
	projection := AuditEventView{
		Actor:             actor,
		AuditEventID:      value.EventID.UUID(),
		SignerID:          value.SignerID.UUID(),
		VaultID:           uuidFrom(value.VaultID),
		AccountID:         uuidFrom(value.AccountID),
		Sequence:          value.Sequence,
		EventType:         string(value.EventType),
		EventPayloadHash:  value.EventPayloadHash,
		PreviousEventHash: "",
		CanonicalHash:     value.CanonicalHash,
		CreatedAt:         value.CreatedAt,
	}

	if value.PreviousEventHash.Valid {
		projection.PreviousEventHash = value.PreviousEventHash.Val
	}

	return projection
}

// uuidFrom lifts an optional typed identifier into an optional plain UUID.
// Absent in is absent out: the projection keeps "not about a vault" and "about
// an unknown vault" distinguishable exactly as the stored event does.
func uuidFrom[T interface{ UUID() uuid.UUID }](value null.Null[T]) null.Null[uuid.UUID] {
	if !value.Valid {
		return null.Null[uuid.UUID]{}
	}

	return null.From(value.Val.UUID())
}

// ToAuditEventViews projects a page of audit events in storage order.
func ToAuditEventViews(values []*audit.Event) []AuditEventView {
	projections := make([]AuditEventView, len(values))
	for index, value := range values {
		projections[index] = ToAuditEventView(value)
	}

	return projections
}
