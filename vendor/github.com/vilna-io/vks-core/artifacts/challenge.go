package artifacts

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
)

// ActivationChallengeVersion is the only ActivationChallenge.Version this
// package produces.
const ActivationChallengeVersion uint64 = 1

// ActivationAttestationVersion is the only ActivationAttestation.Version
// this package produces.
const ActivationAttestationVersion uint64 = 1

const activationNonceLen = 32

// ActivationChallenge is a random, one-time value the hub issues once every
// KeyAttestation agrees (AgreeOnKeyAttestations), binding the account's freshly-derived key
// to a self-test signature before the account is ever activated for real
// signing. Nonce is what makes each challenge usable exactly once: a Digest
// that ignored it would let an old ActivationAttestation be replayed as
// proof of a self-test that never happened.
type ActivationChallenge struct {
	Version             uint64
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	AttemptID           uuid.UUID
	PublicKey           []byte
	Nonce               []byte // 32 bytes
}

// Canonical returns c's domain-independent canonical encoding. Field order
// below is the wire format.
func (c *ActivationChallenge) Canonical() []byte {
	return canonical.New().
		Uint64(c.Version).
		Bytes(c.AccountID[:]).
		String(c.AccountManifestHash).
		Uint64(c.KeyEpoch).
		Bytes(c.AttemptID[:]).
		Bytes(c.PublicKey).
		Bytes(c.Nonce).
		Finish()
}

// Digest is the challenge's identity: the domain-separated SHA-256 of
// Canonical, as raw bytes for embedding directly (for example into MPC
// session binding data) rather than for display. Hash returns the same
// value formatted as the "sha256:<hex>" string every sibling artifact's Hash
// method uses. Domain VKS_ACTIVATION_CHALLENGE_V1.
func (c *ActivationChallenge) Digest() [32]byte {
	return canonical.Hash(canonical.DomainActivationChallenge, c.Canonical())
}

// Hash is Digest formatted as "sha256:<hex>", the same form
// AccountManifest.Hash, TransactionIntent.Hash and accessrule.Rule.Hash use.
// This is what a producer of ActivationAttestation.ChallengeHash must build
// from -- not its own formatting of Digest -- so hub and signer agree on the
// string byte for byte, the same way every other cross-referenced hash in
// this module does.
func (c *ActivationChallenge) Hash() string {
	return canonical.HashString(canonical.DomainActivationChallenge, c.Canonical())
}

// Validate checks the challenge layout, the hub-minted activation-attempt
// bindings, the account public key and the one-time nonce before the
// challenge is admitted to a live attempt.
//
// The key is checked through the profile the account's suite selects, not
// against a hardcoded secp256k1 shape: an ed25519 account's key is 32 raw
// bytes, and a length rule written for one curve would refuse the other.
func (c *ActivationChallenge) Validate(profile keyprofile.Profile) error {
	if c.Version != ActivationChallengeVersion {
		return fmt.Errorf(
			"%w: activation challenge version %d, want %d", ErrUnsupported, c.Version, ActivationChallengeVersion)
	}

	err := validateAccountAttemptBinding(c.AccountID, c.AttemptID, c.AccountManifestHash)
	if err != nil {
		return err
	}

	if profile == nil {
		return fmt.Errorf("%w: no key profile was supplied for the account's suite", ErrUnsupported)
	}

	err = profile.ValidatePublicKey(c.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: activation public key: %w", ErrInvalid, err)
	}

	if len(c.Nonce) != activationNonceLen {
		return fmt.Errorf(
			"%w: activation nonce has length %d, want %d", ErrInvalid, len(c.Nonce), activationNonceLen)
	}

	return nil
}

// ActivationAttestation is a signer's signed proof that it took part in a
// self-test signature over a specific ActivationChallenge, alongside the
// quorum of signers that produced that signature. The hub may mark an
// account active only once it holds a valid ActivationAttestation naming a
// quorum the vault's AccessRule actually authorizes.
type ActivationAttestation struct {
	Version             uint64
	SignerID            uuid.UUID
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	AttemptID           uuid.UUID
	ChallengeHash       string
	QuorumSignerIDs     []uuid.UUID // sorted
	CreatedAtUnixMs     int64
	IdentitySignature   []byte
}

// NewActivationAttestation builds and signs an ActivationAttestation from
// the values a carries. Version and IdentitySignature are always the
// constructor's own, never the caller's.
func NewActivationAttestation(priv identity.PrivateKey, a ActivationAttestation) (*ActivationAttestation, error) {
	a.Version = ActivationAttestationVersion
	a.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainActivationAttestation, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing activation attestation: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return &a, nil
}

// Canonical returns a's domain-independent canonical encoding, excluding
// IdentitySignature for the same reason VaultAcceptance.Canonical does.
// QuorumSignerIDs is sorted on a copy before encoding -- a.QuorumSignerIDs
// is left exactly as given. Field order below is the wire format.
func (a *ActivationAttestation) Canonical() []byte {
	sorted := append([]uuid.UUID(nil), a.QuorumSignerIDs...)
	slices.SortFunc(sorted, func(x, y uuid.UUID) int { return bytes.Compare(x[:], y[:]) })

	return canonical.New().
		Uint64(a.Version).
		Bytes(a.SignerID[:]).
		Bytes(a.AccountID[:]).
		String(a.AccountManifestHash).
		Uint64(a.KeyEpoch).
		Bytes(a.AttemptID[:]).
		String(a.ChallengeHash).
		Repeated(len(sorted), func(i int, sub *canonical.Encoder) {
			sub.Bytes(sorted[i][:])
		}).
		Int64(a.CreatedAtUnixMs).
		Finish()
}

// Verify checks a.IdentitySignature against a.Canonical() under pub.
func (a *ActivationAttestation) Verify(pub identity.PublicKey) error {
	if a.Version != ActivationAttestationVersion {
		return fmt.Errorf(
			"%w: activation attestation version %d, want %d", ErrUnsupported, a.Version, ActivationAttestationVersion)
	}
	if a.SignerID == uuid.Nil {
		return fmt.Errorf("%w: signer_id is required", ErrInvalid)
	}

	err := validateAccountAttemptBinding(a.AccountID, a.AttemptID, a.AccountManifestHash)
	if err != nil {
		return err
	}

	err = identity.Verify(pub, canonical.DomainActivationAttestation, a.Canonical(), a.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying activation attestation: %w", ErrSignatureInvalid, err)
	}

	return nil
}
