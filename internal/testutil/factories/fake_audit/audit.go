package fake_audit

import (
	"crypto/sha256"
	"time"

	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Event builds the opening link of one chain of audit events about the signer
// itself: sequence zero with no previous hash -- the origin the storage
// schema's own CHECK pins -- the no-subject shape the domain's Subject
// constructors spell, and an event type from the vocabulary that fits that
// shape. The canonical bytes and the hash beside them are what the real
// artifact encodes and hashes, never a second opinion; the chain is one
// signer's, so EventAfter inherits the signer id.
func Event() *audit.Event {
	return link(nil, uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), time.Now())
}

// EventAfter builds the next link after prev: one signer throughout, its
// sequence plus one, its canonical hash as the previous hash, and a fresh id
// and timestamp of its own.
func EventAfter(prev *audit.Event) *audit.Event {
	return link(prev, uuid.Must(uuid.NewV7()), prev.SignerID.UUID(), time.Now())
}

// link builds one row over the chain head prev -- nil exactly at the chain's
// opening -- the way the audit service itself assembles one: the artifact
// carries the whole row, and CanonicalBytes and CanonicalHash are derived
// from it, so the hash beside the bytes cannot disagree with them.
func link(prev *audit.Event, eventID, signerID uuid.UUID, occurredAt time.Time) *audit.Event {
	var (
		sequence int64
		previous *string
	)
	if prev != nil {
		sequence = prev.Sequence + 1
		hash := prev.CanonicalHash
		previous = &hash
	}

	artifact := artifacts.AuditEvent{
		Version:           artifacts.AuditEventVersion,
		EventID:           eventID,
		SignerID:          signerID,
		Sequence:          uint64(sequence),
		PreviousEventHash: previousOrEmpty(previous),
		EventType:         artifacts.EventType(audit.EventSignerInitialized),
		EventPayloadHash:  "",
		CreatedAtUnixMs:   occurredAt.UnixMilli(),
		VaultID:           uuid.UUID{},
		AccountID:         uuid.UUID{},
		IdentitySignature: nil,
	}

	return &audit.Event{
		ActorKind:         audit.ActorSystem,
		Actor:             nil,
		EventID:           ids.EventIDFromUUID(eventID),
		SignerID:          ids.SignerIDFromUUID(signerID),
		VaultID:           nil,
		AccountID:         nil,
		Sequence:          sequence,
		PreviousEventHash: previous,
		EventType:         string(audit.EventSignerInitialized),
		EventPayloadHash:  "",
		CanonicalBytes:    artifact.Canonical(),
		CanonicalHash:     artifact.Hash(),
		IdentitySignature: placeholderSignature(artifact.Canonical()),
		CreatedAt:         occurredAt,
		UpdatedAt:         occurredAt,
	}
}

// placeholderSignature mints the non-empty signature bytes the storage schema
// demands (octet_length > 0) over the canonical form. They are NOT a valid
// identity signature -- a factory cannot hold key material, and nothing here
// may pretend one verifies. A test that verifies the chain signs through the
// real audit service fixture.
func placeholderSignature(canonicalBytes []byte) []byte {
	digest := sha256.Sum256(canonicalBytes)

	return digest[:]
}

// previousOrEmpty maps the row's nil predecessor onto the artifact's empty
// string, whose emptiness is what makes a chain's head identifiable.
func previousOrEmpty(previous *string) string {
	if previous == nil {
		return ""
	}

	return *previous
}
