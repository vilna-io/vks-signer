package artifacts

import (
	"bytes"
	"crypto/ed25519"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
)

// DKGAttestationVersion is the only DKGAttestation.Version this package
// produces.
const DKGAttestationVersion uint64 = 1

// DKGAttestation is a signer's signed statement of what a completed DKG
// ceremony produced: the account's public key, the one address derived from
// it, and which account manifest, key epoch and attempt the ceremony ran
// under. AgreeOn checks whether participants attest to the same result.
//
// Each attestation names one address for the account's single address format.
//
// The suite is not a field either. It belongs to the AccountManifest the
// attestation names by hash, and a verifier passes the profile that manifest
// selects into Verify — an attestation that carried its own suite could name
// one the manifest does not.
type DKGAttestation struct {
	Version             uint64
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	AttemptID           uuid.UUID
	PublicKey           []byte
	Address             string
	SignerID            uuid.UUID
	// IdentityPublicKey travels with the attestation so a certificate can be
	// verified offline, with nothing but the file. It is covered by the
	// signature; AccountCertificate verification is what checks it against
	// the vault participant's fingerprint -- Verify below only checks the
	// signature.
	IdentityPublicKey identity.PublicKey
	CreatedAtUnixMs   int64
	IdentitySignature []byte
}

// NewDKGAttestation builds and signs a DKGAttestation from the values a
// carries. Version and IdentitySignature are always the constructor's own,
// never the caller's. IdentityPublicKey is derived from priv rather than
// taken from a, so the key embedded in the attestation can never diverge
// from the key that actually produced IdentitySignature.
func NewDKGAttestation(priv identity.PrivateKey, a DKGAttestation) (*DKGAttestation, error) {
	pub, err := publicKeyFor(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: deriving identity public key: %w", ErrInvalid, err)
	}

	a.Version = DKGAttestationVersion
	a.IdentityPublicKey = pub
	a.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainDKGAttestation, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing DKG attestation: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return &a, nil
}

// Canonical returns a's domain-independent canonical encoding, excluding
// IdentitySignature: the signature stands over the canonical bytes of every
// other field, so including it here would be circular. Field order below is
// the wire format, and matches the field declaration order above.
func (a *DKGAttestation) Canonical() []byte {
	return canonical.New().
		Uint64(a.Version).
		Bytes(a.AccountID[:]).
		String(a.AccountManifestHash).
		Uint64(a.KeyEpoch).
		Bytes(a.AttemptID[:]).
		Bytes(a.PublicKey).
		String(a.Address).
		Bytes(a.SignerID[:]).
		Bytes(a.IdentityPublicKey).
		Int64(a.CreatedAtUnixMs).
		Finish()
}

// Verify checks a's layout and stage bindings, that the key it attests is a
// well-formed public key of the account's suite, and that
// a.IdentitySignature stands over a.Canonical() under pub.
//
// The profile is a parameter rather than something the attestation names,
// because the suite belongs to the account manifest: a verifier reads it
// there (keyprofile.For(manifest.Protocol.Suite)) and hands the answer in.
// An attestation that chose its own profile could choose the one its key
// happens to be well-formed under.
func (a *DKGAttestation) Verify(pub identity.PublicKey, profile keyprofile.Profile) error {
	if a.Version != DKGAttestationVersion {
		return fmt.Errorf(
			"%w: DKG attestation version %d, want %d", ErrUnsupported, a.Version, DKGAttestationVersion)
	}
	if a.SignerID == uuid.Nil {
		return fmt.Errorf("%w: signer_id is required", ErrInvalid)
	}

	err := validateAccountAttemptBinding(a.AccountID, a.AttemptID, a.AccountManifestHash)
	if err != nil {
		return err
	}

	if profile == nil {
		return fmt.Errorf("%w: no key profile was supplied for the account's suite", ErrUnsupported)
	}

	err = profile.ValidatePublicKey(a.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: attested public key: %w", ErrInvalid, err)
	}

	err = identity.Verify(pub, canonical.DomainDKGAttestation, a.Canonical(), a.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying DKG attestation: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// AgreeOn reports the first disagreement in account ID, manifest hash, key epoch,
// attempt ID, public key or address, or "" when those fields agree.
//
// SignerID is deliberately excluded because it names who is attesting.
// Version, CreatedAtUnixMs, IdentityPublicKey and IdentitySignature are
// excluded for the same underlying reason: none of them describe the DKG
// *result*, only how this particular attestation of it was produced.
//
// A slice of length 0 or 1 has nothing to compare and is reported as
// agreement: AgreeOn's job is to detect divergence among the attestations it
// is given, not to enforce a minimum quorum -- a caller that must have heard
// from every participant checks that count itself, the same way
// VaultManifest.Validate checks participant count separately from
// AccessRule.Validate.
//
// A nil element is reported as a disagreement rather than dereferenced: this
// is the only exported entry point AccountCertificate.Verify's check 10
// calls directly, and Verify must never panic on hub-supplied input.
func AgreeOn(attestations []*DKGAttestation) (string, bool) {
	if len(attestations) == 0 {
		return "", true
	}

	first := attestations[0]
	if first == nil {
		return "nil attestation", false
	}

	for _, a := range attestations[1:] {
		if a == nil {
			return "nil attestation", false
		}

		if field := firstDisagreement(first, a); field != "" {
			return field, false
		}
	}

	return "", true
}

// firstDisagreement returns the name of the first field on which b diverges
// from a, among the fields AgreeOn compares, or "" if they agree on all of
// them.
func firstDisagreement(a, b *DKGAttestation) string {
	switch {
	case a.AccountID != b.AccountID:
		return "account_id"
	case a.AccountManifestHash != b.AccountManifestHash:
		return "account_manifest_hash"
	case a.KeyEpoch != b.KeyEpoch:
		return "key_epoch"
	case a.AttemptID != b.AttemptID:
		return "attempt_id"
	case !bytes.Equal(a.PublicKey, b.PublicKey):
		return "public_key"
	case a.Address != b.Address:
		return "address"
	default:
		return ""
	}
}

// publicKeyFor derives the Ed25519 public key embedded in priv -- the second
// half of the seed||public convention crypto/ed25519 uses -- after checking
// priv has the expected length. ed25519.PrivateKey.Public() panics on a
// short slice, and this runs before identity.Sign has had a chance to reject
// one.
func publicKeyFor(priv identity.PrivateKey) (identity.PublicKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf(
			"%w: private key has length %d, want %d", ErrInvalid, len(priv), ed25519.PrivateKeySize)
	}

	pub, ok := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: deriving public key from private key", ErrInvalid)
	}

	return identity.PublicKey(pub), nil
}
