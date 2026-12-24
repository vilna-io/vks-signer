package auditservice

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/gokern/werr/v2"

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

// Chain extends this signer's append-only audit chain. Every method joins the
// caller's transaction and opens none of its own, which is what lets a
// decision and its evidence commit or roll back together.
type Chain struct {
	repo     ChainRepository
	identity Identity
}

// NewChain composes the chain's writer over its storage and its signing identity.
func NewChain(repo ChainRepository, identity Identity) *Chain {
	return &Chain{repo: repo, identity: identity}
}

// Append adds a signed link to this signer's append-only audit chain.
//
// It uses the caller's Manager.Do transaction so the decision and its evidence
// commit together. Opening a separate transaction here would break atomicity.
// The custodian signs canonical bytes without exposing the identity key.
func (c *Chain) Append(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	return c.appendEvent(ctx, appendEntry{subject, eventType, payloadHash, occurredAt, nil}, appendAlways)
}

// AppendWithActor records human attribution inside the caller's transaction.
// The actor is local metadata and leaves the signed chain unchanged.
func (c *Chain) AppendWithActor(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
	actor audit.Actor,
) (*audit.Event, error) {
	if actor.LoginSnapshot == "" || actor.UserID.IsZero() {
		return nil, werr.Wrapf(errorz.BackendFailure, "invalid audit actor")
	}

	return c.appendEvent(ctx, appendEntry{subject, eventType, payloadHash, occurredAt, &actor}, appendAlways)
}

// AppendIfLatestDiffers appends unless this account's latest event already
// has the same type and payload hash. The caller must serialize changes to the
// account state; the audit-chain lock makes the latest-event check and append
// atomic with every other chain writer.
func (c *Chain) AppendIfLatestDiffers(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	return c.appendEvent(
		ctx,
		appendEntry{subject, eventType, payloadHash, occurredAt, nil},
		c.latestDuplicateAccountEvent,
	)
}

// AppendIfAbsent appends unless an event of this type with this payload hash
// is already on the chain, whatever its subject, and answers with that event
// when one is. It records a fact once however often the frame that carries
// it is redelivered. The check runs under the chain lock, so two concurrent
// calls for one pair append one link. The event type must be one of
// audit.RecordedOnceTypes, the types the storage finds by type and payload,
// and the payload hash must name the fact: anything else is refused and
// appends nothing.
func (c *Chain) AppendIfAbsent(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	if !eventType.RecordedOnce() {
		return nil, werr.Wrapf(errorz.BackendFailure, "audit event type %q is not recorded once per fact", eventType)
	}

	if payloadHash == "" {
		return nil, werr.Wrapf(errorz.AuditPayloadHashInvalid, "an append once per fact needs a payload hash")
	}

	return c.appendEvent(
		ctx,
		appendEntry{subject, eventType, payloadHash, occurredAt, nil},
		c.presentEvent,
	)
}

// duplicateCheck is one deduplication policy of an append. It runs under the
// chain lock, before the new link is built, and names the event whose presence
// already answers the call — or reports false, meaning the append must proceed.
type duplicateCheck func(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
) (*audit.Event, bool, error)

// appendAlways is the policy of a plain append: every call adds a link.
func appendAlways(
	context.Context,
	audit.Subject,
	audit.EventType,
	string,
) (*audit.Event, bool, error) {
	return nil, false, nil
}

// appendEntry is what one append records: the subject, the event type and
// payload, the instant, and the human actor when the append is attributed.
type appendEntry struct {
	subject     audit.Subject
	eventType   audit.EventType
	payloadHash string
	occurredAt  time.Time
	actor       *audit.Actor
}

func (c *Chain) appendEvent(
	ctx context.Context,
	entry appendEntry,
	duplicateOf duplicateCheck,
) (*audit.Event, error) {
	if !validPayloadHash(entry.payloadHash) {
		return nil, werr.Wrapf(
			errorz.AuditPayloadHashInvalid,
			"audit event payload hash is neither empty nor %q followed by %d lowercase hex characters",
			hashPrefix,
			hashHexLen,
		)
	}

	metadata, err := c.identity.Metadata(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "reading signer identity for the audit chain")
	}

	// Serialized before the head is read, not after: two appends that read the
	// same head compute the same next sequence, and one of them then dies on
	// the chain's own uniqueness. A second manager decision is not a storage
	// failure, so the loser waits here instead.
	err = c.repo.LockChain(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "serializing the audit chain")
	}

	duplicate, isDuplicate, err := duplicateOf(ctx, entry.subject, entry.eventType, entry.payloadHash)
	if err != nil || isDuplicate {
		return duplicate, err
	}

	head, err := c.chainHead(ctx, metadata.SignerID)
	if err != nil {
		return nil, err
	}

	eventID := ids.NewEventID()

	event, err := audit.NewEvent(head, audit.EventParams{
		EventID:     eventID,
		SignerID:    metadata.SignerID,
		Subject:     entry.subject,
		EventType:   entry.eventType,
		PayloadHash: entry.payloadHash,
		Actor:       entry.actor,
	}, entry.occurredAt)
	if err != nil {
		return nil, werr.Wrapf(err, "building an audit event")
	}

	signature, err := c.identity.SignAuditEvent(ctx, domainsigner.AuditEventCanonical(event.CanonicalBytes))
	if err != nil {
		return nil, werr.Wrapf(err, "signing an audit event")
	}

	event.IdentitySignature = signature

	err = c.repo.Insert(ctx, event)
	if err != nil {
		return nil, werr.Wrapf(err, "appending an audit event")
	}

	return event, nil
}

// chainHead is the signer's latest link, or nil before the first one: the
// genesis link has no predecessor.
func (c *Chain) chainHead(ctx context.Context, signerID ids.SignerID) (*audit.Event, error) {
	head, found, err := c.repo.GetLatestBySignerID(ctx, signerID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the audit chain head")
	}

	if !found {
		head = nil
	}

	return head, nil
}

// latestDuplicateAccountEvent is the account-scoped deduplication policy: it
// names this account's latest event when that event already carries the same
// type and payload hash, and reports false when the append must proceed. An
// event about no account has no head to compare against and is never a duplicate.
func (c *Chain) latestDuplicateAccountEvent(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
) (*audit.Event, bool, error) {
	if !subject.AccountID.Valid {
		return nil, false, nil
	}

	latest, found, err := c.repo.GetLatestByAccountID(ctx, subject.AccountID.Val)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the account audit head")
	}
	if found && latest.EventPayloadHash == payloadHash && latest.EventType == eventType {
		return latest, true, nil
	}

	return nil, false, nil
}

// presentEvent is the chain-wide deduplication policy: it names the earliest
// event of the type with the payload hash, and reports false when there is
// none and the append must proceed.
func (c *Chain) presentEvent(
	ctx context.Context,
	_ audit.Subject,
	eventType audit.EventType,
	payloadHash string,
) (*audit.Event, bool, error) {
	present, found, err := c.repo.FindByTypeAndPayload(ctx, eventType, payloadHash)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the audit chain for the fact")
	}

	return present, found, nil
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
