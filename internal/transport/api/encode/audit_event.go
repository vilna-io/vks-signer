package encode

import (
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// ToAuditEvent renders one link of the append-only chain: its identifiers and
// its hashes, never the canonical bytes it signed nor the signature over them.
// An event whose actor is neither a named person nor the system is refused,
// so no actor is ever invented.
func ToAuditEvent(value view.AuditEventView) (oas.AuditEvent, error) {
	actor, err := toAuditActor(value.Actor)
	if err != nil {
		return oas.AuditEvent{}, err
	}

	return oas.AuditEvent{
		Actor:             actor,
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
	}, nil
}

// ToAuditEvents renders a page of the chain in storage order, and fails
// rather than publish a partial page when one event cannot be shown.
func ToAuditEvents(values []view.AuditEventView) ([]oas.AuditEvent, error) {
	items := make([]oas.AuditEvent, len(values))

	for index, value := range values {
		item, err := ToAuditEvent(value)
		if err != nil {
			return nil, err
		}

		items[index] = item
	}

	return items, nil
}

func toAuditActor(value view.AuditActorView) (oas.AuditActor, error) {
	switch value.Kind {
	case "human":
		if value.UserID.Valid && value.LoginSnapshot.Valid {
			return oas.NewHumanAuditActorAuditActor(
				oas.HumanAuditActor{
					Kind:          oas.HumanAuditActorKindHuman,
					UserID:        value.UserID.Val,
					LoginSnapshot: oas.Login(value.LoginSnapshot.Val),
				},
			), nil
		}

		return oas.AuditActor{}, werr.Wrapf(errorz.BackendFailure, "a person's audit attribution names no user")
	case "system":
		return oas.NewSystemAuditActorAuditActor(oas.SystemAuditActor{Kind: oas.SystemAuditActorKindSystem}), nil
	default:
		return oas.AuditActor{}, werr.Wrapf(
			errorz.BackendFailure, "audit actor kind %q is not one the contract shows", value.Kind,
		)
	}
}

// ToAuditEventList renders one page of audit events with the resolved page it
// came from.
func ToAuditEventList(
	items []view.AuditEventView,
	pager paging.PagerParams,
	total int,
) (*oas.ListAuditEventsResponse, error) {
	rendered, err := ToAuditEvents(items)
	if err != nil {
		return nil, err
	}

	return &oas.ListAuditEventsResponse{Items: rendered, Pager: ToPager(pager, total)}, nil
}
