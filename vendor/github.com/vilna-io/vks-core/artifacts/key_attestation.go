package artifacts

import (
	"bytes"
	"crypto/ed25519"
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/secp256k1"
)

// KeyAttestationVersion is the only KeyAttestation.Version this package
// produces and accepts.
const KeyAttestationVersion uint64 = 1

// ownPublicShareBytes is the length of a SEC1 compressed secp256k1 point.
const ownPublicShareBytes = 33

// KeyOrigin says how the attesting signer came to hold its share of the
// account key.
type KeyOrigin string

// The known key origins.
const (
	// KeyOriginDKG: the share came out of the distributed key generation
	// that created the key. Such an attestation names no base certificate.
	KeyOriginDKG KeyOrigin = "dkg"
	// KeyOriginCarried: the signer already held this share under the base
	// certificate and keeps it unchanged.
	KeyOriginCarried KeyOrigin = "carried"
	// KeyOriginRestored: the signer obtained the share of its seat anew,
	// for the key the base certificate certifies.
	KeyOriginRestored KeyOrigin = "restored"
)

// KeyAttestation is a seat holder's signed statement about the account key
// it holds a share of: which account, account manifest, key epoch and
// attempt, the account's public key and address, the seat its share is
// bound to, the public part of that share, and how the share was obtained.
//
// It names no suite: the suite belongs to the account manifest the
// attestation names by hash, and a verifier passes the profile that manifest
// selects into Verify -- an attestation that carried its own suite could name
// one the manifest does not.
//
// The own public share is a SEC1 compressed secp256k1 point, so this layout
// exists only for accounts whose suite is on secp256k1; Verify refuses any
// other curve with ErrUnsupported. A suite on another curve needs a layout
// that defines its own share encoding.
//
// The own public share is the attesting holder's signed claim; nothing here
// checks it against the share the holder holds. Before accepting a
// certificate, a participant compares its own seat's attested own public
// share with the share it holds and, when the certificate continues an
// earlier certificate, each other seat's with the share that certificate
// records for the seat (VerifySuccessor makes that comparison). Where no
// earlier certificate records a share for a seat, as in an account's first
// certificate, there is nothing to compare with: that own public share stays
// its holder's signed claim.
type KeyAttestation struct {
	Version             uint64
	AccountID           uuid.UUID
	AccountManifestHash string
	KeyEpoch            uint64
	// AttemptID is the attempt every holder's attestation of this key
	// shares.
	AttemptID uuid.UUID
	PublicKey []byte
	Address   string
	SignerID  uuid.UUID
	// Seat is the seat the attesting signer's share is bound to.
	Seat string
	// OwnPublicShare is the public part of the attesting signer's share: a
	// 33-byte SEC1 compressed secp256k1 point.
	OwnPublicShare []byte
	Origin         KeyOrigin
	// BaseCertificateHash is the hash of the certificate whose key a carried
	// or restored share continues. It is empty exactly when Origin is
	// KeyOriginDKG.
	BaseCertificateHash string
	// IdentityPublicKey travels with the attestation so a certificate can be
	// verified offline. It is covered by the signature; Verify checks only
	// the signature under the key it is given, and matching this key against
	// the participant's recorded fingerprint is the certificate's check.
	IdentityPublicKey identity.PublicKey
	CreatedAtUnixMs   int64
	IdentitySignature []byte
}

// NewKeyAttestation builds and signs a KeyAttestation from the values a
// carries. Version, IdentityPublicKey and IdentitySignature are always the
// constructor's own: the embedded key is derived from priv, so it can never
// diverge from the key that produced the signature.
//
// It refuses with ErrInvalid, before signing, every field value Verify
// refuses without a key profile. The account public key is checked only by
// Verify, which is given the profile of the account's suite.
func NewKeyAttestation(priv identity.PrivateKey, a KeyAttestation) (*KeyAttestation, error) {
	err := a.validateFields()
	if err != nil {
		return nil, err
	}

	pub, err := publicKeyFor(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: deriving identity public key: %w", ErrInvalid, err)
	}

	a.Version = KeyAttestationVersion
	a.IdentityPublicKey = pub
	a.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainKeyAttestation, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing key attestation: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return &a, nil
}

// Canonical returns a's canonical encoding without IdentitySignature, which
// stands over these bytes. The fields are encoded in declaration order. It
// must not be called on a nil a.
func (a *KeyAttestation) Canonical() []byte {
	return canonical.New().
		Uint64(a.Version).
		Bytes(a.AccountID[:]).
		String(a.AccountManifestHash).
		Uint64(a.KeyEpoch).
		Bytes(a.AttemptID[:]).
		Bytes(a.PublicKey).
		String(a.Address).
		Bytes(a.SignerID[:]).
		String(a.Seat).
		Bytes(a.OwnPublicShare).
		String(string(a.Origin)).
		String(a.BaseCertificateHash).
		Bytes(a.IdentityPublicKey).
		Int64(a.CreatedAtUnixMs).
		Finish()
}

// Verify checks, in this order: the layout (ErrUnsupported); a non-nil
// signer id, account id and attempt id and a well-formed account manifest
// hash; that a profile is given and is on secp256k1 (ErrUnsupported); that
// the account public key is well-formed under that profile; that the seat is
// a valid seat name; that the own public share is a compressed point on
// secp256k1; that the origin is known and a base certificate hash is present
// and well-formed exactly when the origin is not KeyOriginDKG; and that
// a.IdentitySignature stands over a.Canonical() under pub
// (ErrSignatureInvalid). Shape and content failures, and a nil a, wrap
// ErrInvalid.
//
// The profile is the one the account manifest's suite selects
// (keyprofile.For(manifest.Protocol.Suite)): an attestation that chose its
// own profile could choose one its key happens to be well-formed under.
func (a *KeyAttestation) Verify(pub identity.PublicKey, profile keyprofile.Profile) error {
	if a == nil {
		return fmt.Errorf("%w: no key attestation", ErrInvalid)
	}

	if a.Version != KeyAttestationVersion {
		return fmt.Errorf(
			"%w: key attestation version %d, want %d", ErrUnsupported, a.Version, KeyAttestationVersion)
	}

	err := a.validateBinding()
	if err != nil {
		return err
	}

	err = validateSharedKey(a.PublicKey, profile)
	if err != nil {
		return err
	}

	err = a.validateHolding()
	if err != nil {
		return err
	}

	err = identity.Verify(pub, canonical.DomainKeyAttestation, a.Canonical(), a.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying key attestation: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// validateFields applies every rule of Verify that needs neither a key
// profile nor a signature.
func (a *KeyAttestation) validateFields() error {
	err := a.validateBinding()
	if err != nil {
		return err
	}

	return a.validateHolding()
}

// validateBinding checks the signer and the account, manifest and attempt
// the attestation is about.
func (a *KeyAttestation) validateBinding() error {
	if a.SignerID == uuid.Nil {
		return fmt.Errorf("%w: signer_id is required", ErrInvalid)
	}

	return validateAccountAttemptBinding(a.AccountID, a.AttemptID, a.AccountManifestHash)
}

// validateSharedKey checks that profile exists, is on the one curve whose
// share encoding this layout defines, and accepts the account public key.
func validateSharedKey(publicKey []byte, profile keyprofile.Profile) error {
	if profile == nil {
		return fmt.Errorf("%w: no key profile was supplied for the account's suite", ErrUnsupported)
	}

	if profile.Curve() != protocol.CurveSecp256k1 {
		return fmt.Errorf("%w: key attestation layout %d defines public shares on %s only, not %s",
			ErrUnsupported, KeyAttestationVersion, protocol.CurveSecp256k1, profile.Curve())
	}

	err := profile.ValidatePublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("%w: attested public key: %w", ErrInvalid, err)
	}

	return nil
}

// validateHolding checks the seat, the own public share, the origin and the
// base certificate hash the origin requires.
func (a *KeyAttestation) validateHolding() error {
	err := ValidateSeat(a.Seat)
	if err != nil {
		return err
	}

	err = secp256k1.ValidateCompressedPoint(a.OwnPublicShare)
	if err != nil {
		return fmt.Errorf("%w: own public share: %w", ErrInvalid, err)
	}

	switch a.Origin {
	case KeyOriginDKG:
		if a.BaseCertificateHash != "" {
			return fmt.Errorf("%w: a key from %q names no base certificate", ErrInvalid, KeyOriginDKG)
		}
	case KeyOriginCarried, KeyOriginRestored:
		if !validCanonicalHash(a.BaseCertificateHash) {
			return fmt.Errorf("%w: a %q key needs a well-formed base_certificate_hash", ErrInvalid, a.Origin)
		}
	default:
		return fmt.Errorf("%w: unknown key origin %q", ErrInvalid, a.Origin)
	}

	return nil
}

// nilKeyAttestation is the disagreement AgreeOnKeyAttestations reports for a
// nil element.
const nilKeyAttestation = "nil attestation"

// AgreeOnKeyAttestations reports the first field on which the attestations
// disagree, among account_id, account_manifest_hash, key_epoch, attempt_id,
// public_key, address and base_certificate_hash, or "" and true when they
// agree on all of them.
//
// The signer, seat, own public share and origin are deliberately not
// compared: they differ from holder to holder of one key. Version, time,
// identity key and signature describe how one attestation was produced, not
// the key it attests.
//
// A list of length 0 or 1 is agreement; a caller that needs every holder's
// attestation checks the count itself. A nil element is reported as the
// disagreement "nil attestation" rather than dereferenced.
func AgreeOnKeyAttestations(attestations []*KeyAttestation) (string, bool) {
	if len(attestations) == 0 {
		return "", true
	}

	first := attestations[0]
	if first == nil {
		return nilKeyAttestation, false
	}

	for _, a := range attestations[1:] {
		if a == nil {
			return nilKeyAttestation, false
		}

		if field := firstKeyDisagreement(first, a); field != "" {
			return field, false
		}
	}

	return "", true
}

// firstKeyDisagreement names the first compared field on which b diverges
// from a, or returns "".
func firstKeyDisagreement(a, b *KeyAttestation) string {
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
	case a.BaseCertificateHash != b.BaseCertificateHash:
		return "base_certificate_hash"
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
