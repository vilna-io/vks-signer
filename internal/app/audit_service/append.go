package audit_service

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// hashPrefix and hashHexLen spell the one shape an event payload hash may
// have. vks-core keeps its own copy unexported and the schema states the same
// rule a third time; restating it here is what turns a malformed value into a
// coded refusal instead of a constraint violation from the database.
const (
	hashPrefix = "sha256:"
	hashHexLen = sha256.Size * 2
)

// Append adds a signed link to this signer's append-only audit chain.
//
// It uses the caller's Manager.Do transaction so the decision and its evidence
// commit together. Opening a separate transaction here would break atomicity.
// The custodian signs canonical bytes without exposing the identity key.
func (s *Service) Append(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	return s.appendEvent(ctx, subject, eventType, payloadHash, occurredAt, audit.ActorSystem, nil, appendAlways)
}

// AppendWithActor records human attribution inside the caller's transaction.
// The actor is local metadata and leaves the signed chain unchanged.
func (s *Service) AppendWithActor(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
	actor audit.Actor,
) (*audit.Event, error) {
	if actor.LoginSnapshot == "" || actor.UserID.IsZero() {
		return nil, fmt.Errorf("invalid audit actor: %w", errorz.BackendFailure)
	}

	return s.appendEvent(ctx, subject, eventType, payloadHash, occurredAt, audit.ActorHuman, &actor, appendAlways)
}

// AppendIfLatestDiffers appends unless this account's latest event already
// has the same type and payload hash. The caller must serialize changes to the
// account state; the audit-chain lock makes the latest-event check and append
// atomic with every other chain writer.
func (s *Service) AppendIfLatestDiffers(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	return s.appendEvent(
		ctx,
		subject,
		eventType,
		payloadHash,
		occurredAt,
		audit.ActorSystem,
		nil,
		s.latestDuplicateAccountEvent,
	)
}

// duplicateCheck is one deduplication policy of an append. It runs under the
// chain lock, before the new link is built, and names the event whose presence
// already answers the call — or returns nil, meaning the append must proceed.
type duplicateCheck func(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
) (*audit.Event, error)

// appendAlways is the policy of a plain append: every call adds a link.
func appendAlways(
	context.Context,
	audit.Subject,
	audit.EventType,
	string,
) (*audit.Event, error) {
	return nil, nil //nolint:nilnil // nil means the append must proceed.
}

func (s *Service) appendEvent(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
	actorKind audit.ActorKind,
	actor *audit.Actor,
	duplicateOf duplicateCheck,
) (*audit.Event, error) {
	if !validPayloadHash(payloadHash) {
		return nil, fmt.Errorf(
			"audit event payload hash is neither empty nor %q followed by %d lowercase hex characters: %w",
			hashPrefix, hashHexLen, errorz.AuditPayloadHashInvalid)
	}

	metadata, err := s.identity.Metadata(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading signer identity for the audit chain: %w", err)
	}

	// Serialized before the head is read, not after: two appends that read the
	// same head compute the same next sequence, and one of them then dies on
	// the chain's own uniqueness. A second manager decision is not a storage
	// failure, so the loser waits here instead.
	err = s.repo.LockChain(ctx)
	if err != nil {
		return nil, fmt.Errorf("serializing the audit chain: %w", err)
	}

	duplicate, err := duplicateOf(ctx, subject, eventType, payloadHash)
	if err != nil || duplicate != nil {
		return duplicate, err
	}

	head, err := s.repo.GetLatestBySignerID(ctx, metadata.SignerID)
	if err != nil {
		return nil, fmt.Errorf("reading the audit chain head: %w", err)
	}

	eventID, err := ids.NewEventID()
	if err != nil {
		return nil, fmt.Errorf("minting an audit event id: %w", err)
	}

	event := s.link(head, metadata, eventID, subject, eventType, payloadHash, occurredAt)
	event.ActorKind = actorKind
	event.Actor = actor

	signature, err := s.identity.SignAuditEvent(ctx, domainsigner.AuditEventCanonical(event.CanonicalBytes))
	if err != nil {
		return nil, fmt.Errorf("signing an audit event: %w", err)
	}

	event.IdentitySignature = signature

	err = s.repo.Insert(ctx, event)
	if err != nil {
		return nil, fmt.Errorf("appending an audit event: %w", err)
	}

	return event, nil
}

// latestDuplicateAccountEvent is the account-scoped deduplication policy: it
// names this account's latest event when that event already carries the same
// type and payload hash, and nil when the append must proceed. An event about
// no account has no head to compare against and is never a duplicate.
func (s *Service) latestDuplicateAccountEvent(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
) (*audit.Event, error) {
	if subject.AccountID == nil {
		return nil, nil //nolint:nilnil // nil means no duplicate, not a failed lookup.
	}

	latest, err := s.repo.GetLatestByAccountID(ctx, *subject.AccountID)
	if err != nil {
		return nil, fmt.Errorf("reading the account audit head: %w", err)
	}
	if latest != nil && latest.EventPayloadHash == payloadHash && latest.EventType == string(eventType) {
		return latest, nil
	}

	return nil, nil //nolint:nilnil // nil means the append must proceed.
}

// link builds the next event of the chain over head. head is nil exactly once
// per signer — the first event opens the chain at sequence zero with no
// predecessor, and that emptiness is what makes the head identifiable.
func (*Service) link(
	head *audit.Event,
	metadata domainsigner.Identity,
	eventID ids.EventID,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) *audit.Event {
	var (
		sequence int64
		previous *string
	)

	if head != nil {
		sequence = head.Sequence + 1
		hash := head.CanonicalHash
		previous = &hash
	}

	artifact := artifacts.AuditEvent{
		Version:           artifacts.AuditEventVersion,
		EventID:           eventID.UUID(),
		SignerID:          metadata.SignerID.UUID(),
		VaultID:           subjectUUID(subject.VaultID),
		AccountID:         subjectUUID(subject.AccountID),
		Sequence:          uint64(sequence),
		PreviousEventHash: previousOrEmpty(previous),
		EventType:         artifacts.EventType(eventType),
		EventPayloadHash:  payloadHash,
		CreatedAtUnixMs:   occurredAt.UnixMilli(),
		IdentitySignature: nil,
	}

	return &audit.Event{
		ActorKind: audit.ActorSystem, Actor: nil,
		EventID:           eventID,
		SignerID:          metadata.SignerID,
		VaultID:           subjectPointer(subject.VaultID),
		AccountID:         subjectPointer(subject.AccountID),
		Sequence:          sequence,
		PreviousEventHash: previous,
		EventType:         string(eventType),
		EventPayloadHash:  payloadHash,
		CanonicalBytes:    artifact.Canonical(),
		CanonicalHash:     artifact.Hash(),
		IdentitySignature: nil,
		CreatedAt:         occurredAt,
		UpdatedAt:         occurredAt,
	}
}

// uuidValuer is the one capability both optional subjects share: their own
// uuid, which is what the signed artifact carries.
type uuidValuer interface{ UUID() uuid.UUID }

// subjectUUID maps an optional subject onto the artifact's non-optional
// identifier, which is zero when the event is about no such subject.
func subjectUUID[T uuidValuer](value *T) uuid.UUID {
	if value == nil {
		return uuid.UUID{}
	}

	return (*value).UUID()
}

// subjectPointer copies the subject identifier rather than aliasing the
// caller's, the same discipline Event.Clone keeps for every pointer it
// copies.
func subjectPointer[T any](value *T) *T {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func previousOrEmpty(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}

// validPayloadHash accepts an empty hash — an event with no payload — or the
// exact lowercase form the chain and the schema both require.
func validPayloadHash(value string) bool {
	if value == "" {
		return true
	}

	hex, found := strings.CutPrefix(value, hashPrefix)
	if !found || len(hex) != hashHexLen {
		return false
	}

	for _, character := range hex {
		isDigit := character >= '0' && character <= '9'
		isLowerHex := character >= 'a' && character <= 'f'

		if !isDigit && !isLowerHex {
			return false
		}
	}

	return true
}
