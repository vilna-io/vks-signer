package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
)

// TransactionResultVersion is the sole supported TransactionResult layout.
const TransactionResultVersion uint64 = 1

// TransactionResult is the immutable output of one signing attempt. It
// preserves the exact signed bytes and binds them to every account manifest
// and attempt identity that authorized their production.
type TransactionResult struct {
	Version             uint64
	AccountID           uuid.UUID
	IntentID            uuid.UUID
	IntentHash          string
	AttemptID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	RawTransaction      []byte
	TransactionHash     string
}

// Canonical returns the result's exact domain-independent encoding.
func (r TransactionResult) Canonical() []byte {
	return canonical.New().
		Uint64(r.Version).
		Bytes(r.AccountID[:]).
		Bytes(r.IntentID[:]).
		String(r.IntentHash).
		Bytes(r.AttemptID[:]).
		String(r.AccountManifestHash).
		Uint64(r.KeyEpoch).
		Bytes(r.RawTransaction).
		String(r.TransactionHash).
		Finish()
}

// Hash is the immutable result identity.
func (r TransactionResult) Hash() string {
	return canonical.HashString(canonical.DomainTransactionResult, r.Canonical())
}

// Validate checks the result's version, identities, hashes and exact bytes.
func (r TransactionResult) Validate() error {
	if r.Version != TransactionResultVersion {
		return fmt.Errorf(
			"%w: transaction result version %d, want %d", ErrUnsupported, r.Version, TransactionResultVersion)
	}
	if r.AccountID == uuid.Nil || r.IntentID == uuid.Nil || r.AttemptID == uuid.Nil {
		return fmt.Errorf(
			"%w: account_id, intent_id and attempt_id are required", ErrInvalid)
	}
	if !validCanonicalHash(r.IntentHash) || !validCanonicalHash(r.AccountManifestHash) {
		return fmt.Errorf(
			"%w: intent_hash and account_manifest_hash must be canonical SHA-256 hashes", ErrInvalid)
	}
	if len(r.RawTransaction) == 0 || r.TransactionHash == "" {
		return fmt.Errorf(
			"%w: raw_transaction and transaction_hash are required", ErrInvalid)
	}

	return nil
}
