package artifacts

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// AuditEventVersion is this artifact's schema version, encoded as its first
// canonical field like every sibling.
const AuditEventVersion uint64 = 1

// auditHashPrefix is the required prefix of a non-empty EventPayloadHash.
const auditHashPrefix = "sha256:"

// auditHashHexLen is the length in hex characters of the SHA-256 digest that
// follows auditHashPrefix.
const auditHashHexLen = sha256.Size * 2

// EventType identifies a security-significant event.
type EventType string

const (
	EventSignerInitialized   EventType = "SIGNER_INITIALIZED"
	EventHubPaired           EventType = "HUB_PAIRED"
	EventHubUnpaired         EventType = "HUB_UNPAIRED"
	EventInvitationReceived  EventType = "INVITATION_RECEIVED"
	EventManifestAccepted    EventType = "MANIFEST_ACCEPTED"
	EventManifestRejected    EventType = "MANIFEST_REJECTED"
	EventCeremonyStarted     EventType = "CEREMONY_STARTED"
	EventCeremonySucceeded   EventType = "CEREMONY_SUCCEEDED"
	EventCeremonyFailed      EventType = "CEREMONY_FAILED"
	EventCeremonyAborted     EventType = "CEREMONY_ABORTED"
	EventMismatchDetected    EventType = "MISMATCH_DETECTED"
	EventReplayDetected      EventType = "REPLAY_DETECTED"
	EventMaterialPersisted   EventType = "MATERIAL_PERSISTED"
	EventMaterialQuarantined EventType = "MATERIAL_QUARANTINED"
	EventMaterialActivated   EventType = "MATERIAL_ACTIVATED"
	EventActivationSigned    EventType = "ACTIVATION_SIGNED"
	EventCertificateAccepted EventType = "CERTIFICATE_ACCEPTED"
	EventIntegrityFailure    EventType = "STARTUP_INTEGRITY_FAILURE"

	// EventTransactionReceived, EventTransactionDecided and EventTransactionSigned
	// record receipt, an approval decision and signature production.
	EventTransactionReceived EventType = "TRANSACTION_RECEIVED"
	EventTransactionDecided  EventType = "TRANSACTION_DECIDED"
	EventTransactionSigned   EventType = "TRANSACTION_SIGNED"
)

// EventTypes lists every EventType in declaration order.
func EventTypes() []EventType {
	return []EventType{
		EventSignerInitialized,
		EventHubPaired,
		EventHubUnpaired,
		EventInvitationReceived,
		EventManifestAccepted,
		EventManifestRejected,
		EventCeremonyStarted,
		EventCeremonySucceeded,
		EventCeremonyFailed,
		EventCeremonyAborted,
		EventMismatchDetected,
		EventReplayDetected,
		EventMaterialPersisted,
		EventMaterialQuarantined,
		EventMaterialActivated,
		EventActivationSigned,
		EventCertificateAccepted,
		EventIntegrityFailure,
		EventTransactionReceived,
		EventTransactionDecided,
		EventTransactionSigned,
	}
}

// AuditEvent is one link of an append-only hash chain.
//
// PreviousEventHash is "sha256:..." of the previous event's Hash(), or the
// empty string for the first event in the chain -- that emptiness is what
// makes a chain's head identifiable, so it is a value, not a missing field.
//
// EventPayloadHash is a hash, never a payload: the chain proves that an
// event of this type happened in this order, and payloads are where secrets
// would enter an artifact that is meant to be shown. That is enforced rather
// than asked for -- validAuditHash holds it to "sha256:" + 64 lowercase hex
// characters, or empty when the event has no payload -- at both ends:
// NewAuditEvent will not mint one otherwise, and VerifyChain rejects one that
// arrived from a file.
type AuditEvent struct {
	Version           uint64
	EventID           uuid.UUID
	SignerID          uuid.UUID
	Sequence          uint64
	PreviousEventHash string
	EventType         EventType
	EventPayloadHash  string
	CreatedAtUnixMs   int64
	// VaultID and AccountID are independent optional subjects; uuid.Nil means
	// the corresponding subject is absent. Both follow the timestamp on the wire.
	VaultID           uuid.UUID
	AccountID         uuid.UUID
	IdentitySignature []byte
}

// NewAuditEvent signs e with priv and returns the completed event. It sets
// Version, so a caller cannot emit an event claiming another version.
func NewAuditEvent(priv identity.PrivateKey, event AuditEvent) (*AuditEvent, error) {
	if !validAuditHash(event.EventPayloadHash) {
		return nil, fmt.Errorf(
			"%w: event_payload_hash is %d characters and is neither empty nor %q "+
				"followed by %d lowercase hex characters", ErrInvalid,
			len(event.EventPayloadHash), auditHashPrefix, auditHashHexLen)
	}

	event.Version = AuditEventVersion
	event.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainAuditEvent, event.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing audit event: %w", ErrInvalid, err)
	}

	event.IdentitySignature = sig

	return &event, nil
}

// Canonical returns the domain-independent encoding without IdentitySignature.
// Field order is part of the wire format.
func (e *AuditEvent) Canonical() []byte {
	return canonical.New().
		Uint64(e.Version).
		Bytes(e.EventID[:]).
		Bytes(e.SignerID[:]).
		Uint64(e.Sequence).
		String(e.PreviousEventHash).
		String(string(e.EventType)).
		String(e.EventPayloadHash).
		Int64(e.CreatedAtUnixMs).
		Bytes(e.VaultID[:]).
		Bytes(e.AccountID[:]).
		Finish()
}

// Hash is what the next event's PreviousEventHash must equal:
// "sha256:<hex>" over domain VKS_AUDIT_EVENT_V1.
func (e *AuditEvent) Hash() string {
	return canonical.HashString(canonical.DomainAuditEvent, e.Canonical())
}

// Verify checks the version, then e.IdentitySignature against e.Canonical()
// under pub. A version other than AuditEventVersion is ErrUnsupported, and
// its signature is not evaluated.
func (e *AuditEvent) Verify(pub identity.PublicKey) error {
	if e.Version != AuditEventVersion {
		return fmt.Errorf(
			"%w: audit event version %d, want %d", ErrUnsupported, e.Version, AuditEventVersion)
	}

	err := identity.Verify(pub, canonical.DomainAuditEvent, e.Canonical(), e.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying audit event: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// VerifyChain checks that events form one unbroken chain for one signer:
// sequences ascending from 0 with no gap, each PreviousEventHash equal to
// the previous element's Hash(), one SignerID throughout, and every element
// passing Verify under pub: the supported version and a valid signature. It
// reports the index of the first break.
//
// The head is held to the same link rule as every other element: at
// sequence 0 there is no previous element, so its PreviousEventHash must be
// empty. A head that names a predecessor while claiming to be the first
// event contradicts itself, and accepting it would let a chain that had its
// beginning cut off present the remainder as complete.
//
// Every failure carries ErrSignatureInvalid, structural breaks
// included: a chain is a signer's signed statement of its own history, and a
// gap, a broken link or a spliced-in foreign SignerID means that statement
// does not hold -- exactly what a bad signature means. A consumer branches on
// one class for "this audit log is not trustworthy" rather than on prose.
// When an element fails Verify, the chain error also keeps that element's
// own error, so an element of an unsupported version is ErrUnsupported as
// well.
//
// A nil element is reported rather than dereferenced: this runs over a file
// somebody else wrote, and it must never panic on one.
//
// An empty slice is a valid chain: a signer that has emitted nothing has
// nothing to contradict.
//
// What VerifyChain does NOT do, and the caller must: relate pub to
// events[0].SignerID. This function proves a chain is internally consistent
// and signed by whoever holds pub -- it cannot prove pub belongs to the
// signer the chain names, because it has nothing to check that against.
// Supply both halves of a fabricated history and the verdict is green, by
// construction and by design: every Verify(pub) in this package has the same
// contract, and giving this one a private notion of key trust would put two
// trust models in one package.
//
// So pub must come from a binding the caller already trusts for that
// SignerID. The established source is KeyAttestation.IdentityPublicKey of
// the same SignerID, which AccountCertificate.Verify check 9 is what makes
// trustworthy -- the same key the certificate's own acceptances are verified
// under. A caller that instead takes pub from beside the chain it is checking
// has verified that the file agrees with itself and nothing more.
func VerifyChain(events []*AuditEvent, pub identity.PublicKey) error {
	var signerID uuid.UUID

	for i, event := range events {
		if event == nil {
			return fmt.Errorf("%w: audit event %d is nil", ErrSignatureInvalid, i)
		}

		if i == 0 {
			signerID = event.SignerID
		}

		err := checkElement(events, i, signerID, pub)
		if err != nil {
			return err
		}
	}

	return nil
}

// checkElement holds VerifyChain's per-element rules -- one signer, the
// sequence number, the hash link and the signature. It is a separate function
// so VerifyChain itself stays a loop over a nil guard and one call: the rules
// below are what a reader comes here for, and they are easier to read as four
// consecutive checks than as four more levels inside the loop.
func checkElement(events []*AuditEvent, i int, signerID uuid.UUID, pub identity.PublicKey) error {
	event := events[i]

	if event.SignerID != signerID {
		return fmt.Errorf(
			"%w: audit event %d belongs to signer %s, but the chain starts with signer %s", ErrSignatureInvalid,
			i, event.SignerID, signerID)
	}

	// The sequence must be the element's own position: that is "ascending
	// from 0 with no gap" written as one comparison rather than a running
	// counter, and it makes the head's 0 as load-bearing as every step after
	// it.
	if event.Sequence != uint64(i) {
		return fmt.Errorf(
			"%w: audit event %d has sequence %d, want %d", ErrSignatureInvalid, i, event.Sequence, i)
	}

	if !validAuditHash(event.EventPayloadHash) {
		return fmt.Errorf(
			"%w: audit event %d has an event_payload_hash of %d characters, which is neither "+
				"empty nor %q followed by %d lowercase hex characters", ErrSignatureInvalid,
			i, len(event.EventPayloadHash), auditHashPrefix, auditHashHexLen)
	}

	err := checkLink(events, i)
	if err != nil {
		return err
	}

	err = event.Verify(pub)
	if err != nil {
		return fmt.Errorf(
			"%w: audit event %d does not verify: %w", ErrSignatureInvalid, i, err)
	}

	return nil
}

// checkLink is VerifyChain's hash-link step for element i: it recomputes the
// previous element's Hash() and compares it with events[i].PreviousEventHash.
// Recomputing is the whole point -- comparing two stored PreviousEventHash
// strings would check that a list agrees with itself about its own labels,
// not that each event actually follows the one before it.
func checkLink(events []*AuditEvent, i int) error {
	want := ""
	if i > 0 {
		want = events[i-1].Hash()
	}

	if events[i].PreviousEventHash != want {
		if i == 0 {
			return fmt.Errorf(
				"%w: audit event 0 is the head of the chain but names a predecessor", ErrSignatureInvalid)
		}

		return fmt.Errorf(
			"%w: audit event %d does not follow event %d: its previous_event_hash is not that event's hash",
			ErrSignatureInvalid,
			i,
			i-1,
		)
	}

	return nil
}

// validAuditHash reports whether h is an acceptable EventPayloadHash: either
// empty, or auditHashPrefix followed by exactly auditHashHexLen lowercase hex
// characters.
//
// Empty is a value, not a gap: an event with no payload has no payload hash,
// the same way an empty PreviousEventHash is what identifies a chain's head.
//
// Lowercase hex gives each digest one canonical representation. Restricting
// this field to a hash also prevents accidentally embedding payload secrets.
//
// PreviousEventHash needs no equivalent: VerifyChain already holds it to a
// stricter rule, since it must equal a hash this package computed.
func validAuditHash(h string) bool {
	if h == "" {
		return true
	}

	if !strings.HasPrefix(h, auditHashPrefix) {
		return false
	}

	digest := h[len(auditHashPrefix):]
	if len(digest) != auditHashHexLen {
		return false
	}

	for _, c := range digest {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}
