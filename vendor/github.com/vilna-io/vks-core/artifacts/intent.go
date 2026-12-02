package artifacts

import (
	"fmt"

	"github.com/google/uuid"
	"github.com/vilna-io/cryptostd/caip"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// IntentVersion is the only TransactionIntent.Version this package produces.
const IntentVersion uint64 = 1

// TransactionIntent describes a transaction signing request. Payload is opaque
// at this layer; its encoding and interpretation belong to the chain family.
//
// There is no family field. The family is read off ChainGID's CAIP-2
// namespace (protocol.FamilyOfChainGID), so an intent cannot name one family
// and a chain id belonging to another. Kind says what the payload asks for:
// a transfer, or the one-off nonce initialisation Solana needs.
type TransactionIntent struct {
	Version             uint64
	IntentID            uuid.UUID
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	ChainGID            string // CAIP-2, e.g. "eip155:11155111"
	Kind                protocol.IntentKind
	Payload             []byte // family-specific canonical encoding
	CreatedAtUnixMs     int64
	ExpiresAtUnixMs     int64
}

// Canonical returns t's domain-independent canonical encoding: the exact
// byte sequence hub and signer must agree on before a signature is
// collected. Payload is encoded as-is, byte for byte, and never parsed --
// this package has no code to decode it, by design. Field order below is
// the wire format, and matches the field declaration order above.
func (t *TransactionIntent) Canonical() []byte {
	return canonical.New().
		Uint64(t.Version).
		Bytes(t.IntentID[:]).
		Bytes(t.AccountID[:]).
		String(t.AccountManifestHash).
		Uint64(t.KeyEpoch).
		String(t.ChainGID).
		String(string(t.Kind)).
		Bytes(t.Payload).
		Int64(t.CreatedAtUnixMs).
		Int64(t.ExpiresAtUnixMs).
		Finish()
}

// Hash is the intent's identity: "sha256:<hex>" over Canonical, domain-
// separated as VKS_TX_INTENT_V1. A signer recomputes it from the intent it
// received before it ever prepares a signing plan from it.
func (t *TransactionIntent) Hash() string {
	return canonical.HashString(canonical.DomainTxIntent, t.Canonical())
}

// Validate checks t against the structural rules a TransactionIntent must
// satisfy before a signing ceremony may use it. Every rejection carries
// ErrIntentInvalid -- the one class this artifact's validation failures
// carry -- except a foreign layout version, which is ErrUnsupported like
// everywhere else.
//
// Validate takes no clock: this module is the one code hub and signer must
// execute byte-for-byte identically, and reaching for time.Now() would make
// the same call return a different answer depending on when each process
// happened to run it. "Expired" is instead the same self-consistency check
// the manifests already use for their own CreatedAtUnixMs /
// ExpiresAtUnixMs pair: an intent whose window does not extend past its own
// creation is expired on its face, independently of any wall clock.
// Enforcing that Payload actually reached a signer before ExpiresAtUnixMs
// passed is a concern for whichever caller holds a clock -- the hub or the
// signer applying t at runtime -- not for this artifact.
//
// Which chain ids the account's address format actually admits is not
// checked here either: that is the family's Networks table
// (chain.Family.Networks), and this module does not know which family
// packages the calling binary linked.
//
// Kind is checked for non-emptiness only. The closed set this method used
// to police against protocol's own ENUM block is gone: which kinds exist is
// now a per-family question (chain.Family.Actions, and each family's own
// Action enum in its own package), and this artifact has no business
// naming a kind it does not decode. The door is open on purpose, not a gap
// -- NewIntent is where each family enforces its supported kinds.
func (t *TransactionIntent) Validate() error {
	if t.Version != IntentVersion {
		return fmt.Errorf(
			"%w: transaction intent version %d, want %d", ErrUnsupported, t.Version, IntentVersion)
	}

	if t.AccountID == uuid.Nil || t.IntentID == uuid.Nil {
		return fmt.Errorf("%w: account_id and intent_id are required", ErrIntentInvalid)
	}

	if !validCanonicalHash(t.AccountManifestHash) {
		return fmt.Errorf("%w: account_manifest_hash is malformed", ErrIntentInvalid)
	}
	if t.ExpiresAtUnixMs <= t.CreatedAtUnixMs {
		return fmt.Errorf(
			"%w: expires_at_unix_ms %d does not come after created_at_unix_ms %d", ErrIntentInvalid,
			t.ExpiresAtUnixMs, t.CreatedAtUnixMs)
	}

	if t.Kind == "" {
		return fmt.Errorf("%w: kind is required", ErrIntentInvalid)
	}

	if len(t.Payload) == 0 {
		return fmt.Errorf("%w: payload is empty", ErrIntentInvalid)
	}

	return validateChainGID(t.ChainGID)
}

// validateChainGID checks that chainGID is in CAIP-2 form -- caip's grammar,
// the one implementation of it this module shares -- and that its namespace
// names a family this module knows. Both, not either: the grammar alone
// would admit "foobar:1", which no signer could ever prepare, and the
// namespace lookup alone would admit a reference of any shape.
func validateChainGID(chainGID string) error {
	if !caip.IsValidChainID(chainGID) {
		return fmt.Errorf("%w: chain gid %q is not in CAIP-2 form", ErrIntentInvalid, chainGID)
	}

	_, ok := protocol.FamilyOfChainGID(chainGID)
	if !ok {
		return fmt.Errorf(
			"%w: chain gid %q names no chain family this module knows", ErrIntentInvalid, chainGID)
	}

	return nil
}

// ChainIntent hands t to the chain adapter as a chain.Intent: the same chain
// id, kind and Payload, unchanged. Payload is shared, not copied -- sharing
// is enough to keep it byte-identical, including when the caller's Payload
// is itself a slice of a larger array.
func (t *TransactionIntent) ChainIntent() chain.Intent {
	return chain.Intent{
		ChainGID: t.ChainGID,
		Kind:     t.Kind,
		Payload:  t.Payload,
	}
}
