package encode

import (
	"github.com/gokern/paging"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ToAuditEvent renders one link of the append-only chain: its identifiers and
// its hashes, never the canonical bytes it signed nor the signature over them.
func ToAuditEvent(value view.AuditEventView) oas.AuditEvent {
	return oas.AuditEvent{
		Actor:             toAuditActor(value.Actor),
		AuditEventID:      value.AuditEventID,
		SignerID:          value.SignerID,
		VaultID:           optUUID(value.VaultID),
		AccountID:         optUUID(value.AccountID),
		Sequence:          value.Sequence,
		EventType:         value.EventType,
		EventPayloadHash:  oas.AuditEventPayloadHash(value.EventPayloadHash),
		PreviousEventHash: optHash(value.PreviousEventHash),
		CanonicalHash:     oas.Hash(value.CanonicalHash),
		DecisionSource:    oas.OptDecisionSource{Value: "", Set: false},
		Explanation:       oas.OptString{Value: "", Set: false},
		CreatedAt:         value.CreatedAt,
	}
}

// ToAuditEvents renders a page of the chain in storage order.
func ToAuditEvents(values []view.AuditEventView) []oas.AuditEvent {
	items := make([]oas.AuditEvent, len(values))
	for index, value := range values {
		items[index] = ToAuditEvent(value)
	}

	return items
}

func toAuditActor(value view.AuditActorView) oas.AuditActor {
	switch value.Kind {
	case "human":
		if value.UserID.Valid && value.LoginSnapshot.Valid {
			return oas.NewHumanAuditActorAuditActor(
				oas.HumanAuditActor{
					Kind:          oas.HumanAuditActorKindHuman,
					UserID:        value.UserID.Val,
					LoginSnapshot: oas.Login(value.LoginSnapshot.Val),
				},
			)
		}
	case "system":
		return oas.NewSystemAuditActorAuditActor(oas.SystemAuditActor{Kind: oas.SystemAuditActorKindSystem})
	default:
		return oas.NewHistoricalUnknownAuditActorAuditActor(
			oas.HistoricalUnknownAuditActor{Kind: oas.HistoricalUnknownAuditActorKindHistoricalUnknown},
		)
	}

	return oas.NewHistoricalUnknownAuditActorAuditActor(
		oas.HistoricalUnknownAuditActor{Kind: oas.HistoricalUnknownAuditActorKindHistoricalUnknown},
	)
}

// ToAuditEventList renders one page of audit events with the resolved page it
// came from.
func ToAuditEventList(items []view.AuditEventView, pager paging.PagerParams, total int) *oas.ListAuditEventsResponse {
	return &oas.ListAuditEventsResponse{Items: ToAuditEvents(items), Pager: ToPager(pager, total)}
}
