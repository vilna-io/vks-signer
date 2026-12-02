package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// VaultAcceptanceVersion is the only VaultAcceptance.Version this package
// produces.
const VaultAcceptanceVersion uint64 = 1

// Decision is a manager's verdict, on a vault it was invited to or on a
// transaction it was asked to sign. The values are lowercase, like every
// other enum in this vocabulary, and they travel inside signed
// canonical bytes: hub and signer compare them as strings.
type Decision string

const (
	DecisionAccepted Decision = "accepted"
	DecisionRejected Decision = "rejected"
)

// VaultAcceptance is a signer's signed statement that it has seen a specific
// VaultManifest and decided whether to take part. The hub collects one from
// every participant before the vault becomes active and any account can be
// created inside it. The hub is untrusted: it must not be able to turn a
// rejection into an acceptance, nor point an acceptance at a different vault
// or signer — Canonical covers every field that matters to that guarantee.
//
// There is no vault id field. VaultHash identifies the manifest exactly,
// and the manifest carries the id: a second, separately-editable name for the
// same thing would only give a hostile hub something to disagree with.
type VaultAcceptance struct {
	Version           uint64
	VaultHash         string
	SignerID          uuid.UUID
	Decision          Decision
	DecidedAtUnixMs   int64
	IdentitySignature []byte
}

// NewVaultAcceptance builds and signs a VaultAcceptance for signerID's
// decision on the vault identified by vaultHash.
func NewVaultAcceptance(priv identity.PrivateKey, vaultHash string, signerID uuid.UUID,
	decision Decision, atUnixMs int64,
) (*VaultAcceptance, error) {
	a := &VaultAcceptance{
		Version:           VaultAcceptanceVersion,
		VaultHash:         vaultHash,
		SignerID:          signerID,
		Decision:          decision,
		DecidedAtUnixMs:   atUnixMs,
		IdentitySignature: nil,
	}

	sig, err := identity.Sign(priv, canonical.DomainVaultAcceptance, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing vault acceptance: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return a, nil
}

// Canonical returns a's domain-independent canonical encoding, excluding
// IdentitySignature: the signature stands over the canonical bytes of every
// other field, so including it here would be circular. Field order below is
// the wire format.
func (a *VaultAcceptance) Canonical() []byte {
	return canonical.New().
		Uint64(a.Version).
		String(a.VaultHash).
		Bytes(a.SignerID[:]).
		String(string(a.Decision)).
		Int64(a.DecidedAtUnixMs).
		Finish()
}

// Verify checks a.IdentitySignature against a.Canonical() under pub.
func (a *VaultAcceptance) Verify(pub identity.PublicKey) error {
	err := identity.Verify(pub, canonical.DomainVaultAcceptance, a.Canonical(), a.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying vault acceptance: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// Validate checks the acceptance layout, its signer and the shape of the
// vault hash it decides on. It takes no clock, as everywhere in this package.
func (a *VaultAcceptance) Validate() error {
	if a.Version != VaultAcceptanceVersion {
		return fmt.Errorf(
			"%w: vault acceptance version %d, want %d", ErrUnsupported, a.Version, VaultAcceptanceVersion)
	}
	if a.SignerID == uuid.Nil {
		return fmt.Errorf("%w: signer_id is required", ErrInvalid)
	}
	if !validCanonicalHash(a.VaultHash) {
		return fmt.Errorf("%w: vault_hash is malformed", ErrInvalid)
	}
	if a.Decision != DecisionAccepted && a.Decision != DecisionRejected {
		return fmt.Errorf(
			"%w: decision %q is neither %q nor %q", ErrInvalid, a.Decision, DecisionAccepted, DecisionRejected)
	}

	return nil
}
