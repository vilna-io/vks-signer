package artifacts

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// ApprovalVersion is the only TransactionApproval.Version this package
// produces.
const ApprovalVersion uint64 = 1

// intentHashPrefix is the required prefix of a TransactionApproval's
// IntentHash, matching TransactionIntent.Hash's own formatting.
const intentHashPrefix = "sha256:"

// intentHashHexLen is the length in hex characters of the digest that
// follows intentHashPrefix.
const intentHashHexLen = sha256.Size * 2

// TransactionApproval is a signer's signed decision on a TransactionIntent
// it was asked to sign: approve (DecisionAccepted) or refuse
// (DecisionRejected). It is the family of VaultAcceptance: Canonical
// covers every field except IdentitySignature, Verify checks the identity
// signature over Canonical(), and Validate is structural only -- wall-clock
// is the caller's, as everywhere in this package.
//
// IntentHash binds the approval to the exact intent bytes: "sha256:<hex>",
// as returned by TransactionIntent.Hash. Callers must compare it against
// the intended transaction's hash to prevent replay against another intent.
type TransactionApproval struct {
	Version             uint64
	SignerID            uuid.UUID
	AccountID           uuid.UUID
	IntentID            uuid.UUID
	IntentHash          string
	AccountManifestHash string
	KeyEpoch            uint64
	Decision            Decision
	DecidedAtUnixMs     int64
	IdentitySignature   []byte
}

// NewTransactionApproval builds and signs a TransactionApproval for
// signerID's decision on the transaction intent identified by accountID,
// intentID and intentHash.
func NewTransactionApproval(priv identity.PrivateKey, signerID, accountID, intentID uuid.UUID,
	intentHash, accountManifestHash string, keyEpoch uint64, decision Decision, atUnixMs int64,
) (*TransactionApproval, error) {
	a := &TransactionApproval{
		Version:             ApprovalVersion,
		SignerID:            signerID,
		AccountID:           accountID,
		IntentID:            intentID,
		IntentHash:          intentHash,
		AccountManifestHash: accountManifestHash,
		KeyEpoch:            keyEpoch,
		Decision:            decision,
		DecidedAtUnixMs:     atUnixMs,
		IdentitySignature:   nil,
	}

	sig, err := identity.Sign(priv, canonical.DomainTransactionApproval, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing transaction approval: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return a, nil
}

// Canonical returns a's domain-independent canonical encoding, excluding
// IdentitySignature: the signature stands over the canonical bytes of every
// other field, so including it here would be circular. Field order below is
// the wire format, and matches the field declaration order above.
func (a *TransactionApproval) Canonical() []byte {
	return canonical.New().
		Uint64(a.Version).
		Bytes(a.SignerID[:]).
		Bytes(a.AccountID[:]).
		Bytes(a.IntentID[:]).
		String(a.IntentHash).
		String(a.AccountManifestHash).
		Uint64(a.KeyEpoch).
		String(string(a.Decision)).
		Int64(a.DecidedAtUnixMs).
		Finish()
}

// Verify checks a.IdentitySignature against a.Canonical() under pub.
func (a *TransactionApproval) Verify(pub identity.PublicKey) error {
	if a.Version != ApprovalVersion {
		return fmt.Errorf(
			"%w: transaction approval version %d, want %d", ErrUnsupported, a.Version, ApprovalVersion)
	}

	err := identity.Verify(pub, canonical.DomainTransactionApproval, a.Canonical(), a.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying transaction approval: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// Validate checks a against the structural rules a TransactionApproval must
// satisfy before a ceremony may treat it as a participant's decision on a
// transaction. It takes no clock: whether the underlying intent's window has
// actually elapsed is the caller's concern, the same way
// TransactionIntent.Validate documents for its own ExpiresAtUnixMs.
func (a *TransactionApproval) Validate() error {
	if a.Version != ApprovalVersion {
		return fmt.Errorf(
			"%w: transaction approval version %d, want %d", ErrUnsupported, a.Version, ApprovalVersion)
	}
	if a.SignerID == uuid.Nil || a.AccountID == uuid.Nil || a.IntentID == uuid.Nil {
		return fmt.Errorf(
			"%w: signer_id, account_id and intent_id are required", ErrInvalid)
	}

	if !validIntentHash(a.IntentHash) {
		return fmt.Errorf(
			"%w: intent_hash is %d characters and is not %q followed by %d lowercase hex characters", ErrInvalid,
			len(a.IntentHash), intentHashPrefix, intentHashHexLen)
	}

	if !validCanonicalHash(a.AccountManifestHash) {
		return fmt.Errorf("%w: account_manifest_hash is malformed", ErrInvalid)
	}

	if a.Decision != DecisionAccepted && a.Decision != DecisionRejected {
		return fmt.Errorf(
			"%w: decision %q is neither %q nor %q", ErrInvalid, a.Decision, DecisionAccepted, DecisionRejected)
	}

	return nil
}

// validIntentHash reports whether h has the shape TransactionIntent.Hash
// always produces: intentHashPrefix followed by exactly intentHashHexLen
// lowercase hex characters. Unlike AuditEvent's EventPayloadHash, empty is
// not an acceptable value here: an approval always decides on one specific
// intent, so it always carries that intent's hash.
//
// Held to the same shape validCanonicalHash (vault_manifest.go) and
// validAuditHash (audit.go) already hold their own hash-shaped fields to,
// and for the same
// reason: canonical encoding is byte-sensitive, so "sha256:AB..." and
// "sha256:ab..." name the same digest but would produce two different
// approvals, and a validator looser than its producer is a divergence
// vector.
func validIntentHash(h string) bool {
	if !strings.HasPrefix(h, intentHashPrefix) {
		return false
	}

	digest := h[len(intentHashPrefix):]
	if len(digest) != intentHashHexLen {
		return false
	}

	for _, c := range digest {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}
