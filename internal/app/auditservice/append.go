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
	return c.appendEvent(ctx, subject, eventType, payloadHash, occurredAt, nil, appendAlways)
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

	return c.appendEvent(ctx, subject, eventType, payloadHash, occurredAt, &actor, appendAlways)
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
		subject,
		eventType,
		payloadHash,
		occurredAt,
		nil,
		c.latestDuplicateAccountEvent,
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

func (c *Chain) appendEvent(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
	actor *audit.Actor,
	duplicateOf duplicateCheck,
) (*audit.Event, error) {
	if !validPayloadHash(payloadHash) {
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

	duplicate, err := duplicateOf(ctx, subject, eventType, payloadHash)
	if err != nil || duplicate != nil {
		return duplicate, err
	}

	head, err := c.repo.GetLatestBySignerID(ctx, metadata.SignerID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the audit chain head")
	}

	eventID := ids.NewEventID()

	event, err := audit.NewEvent(head, audit.EventParams{
		EventID:     eventID,
		SignerID:    metadata.SignerID,
		Subject:     subject,
		EventType:   eventType,
		PayloadHash: payloadHash,
		Actor:       actor,
	}, occurredAt)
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

// latestDuplicateAccountEvent is the account-scoped deduplication policy: it
// names this account's latest event when that event already carries the same
// type and payload hash, and nil when the append must proceed. An event about
// no account has no head to compare against and is never a duplicate.
func (c *Chain) latestDuplicateAccountEvent(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
) (*audit.Event, error) {
	if !subject.AccountID.Valid {
		return nil, nil //nolint:nilnil // nil means no duplicate, not a failed lookup.
	}

	latest, err := c.repo.GetLatestByAccountID(ctx, subject.AccountID.Val)
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account audit head")
	}
	if latest != nil && latest.EventPayloadHash == payloadHash && latest.EventType == eventType {
		return latest, nil
	}

	return nil, nil //nolint:nilnil // nil means the append must proceed.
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
