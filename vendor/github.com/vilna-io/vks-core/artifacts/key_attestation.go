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

// KeyAttestationVersion is the only KeyAttestation.Version this package
// produces and accepts.
const KeyAttestationVersion uint64 = 1

// librarySessionIDBytes is the length of the session id the signing library
// returns for a run of every suite this package declares: a SHA-256 value.
const librarySessionIDBytes = 32

// KeyAttestation is a seat holder's signed statement about the account key
// it holds a share of: which account, account manifest, key epoch and
// session, the account's public key and address, the seat its share is
// bound to, the public part of that share encoded by the key profile of the
// account's suite, the session id the signing library returned for the run
// that produced the share and, above key epoch 0, the certificate whose
// state the run started from.
//
// It names no suite: the suite belongs to the account manifest the
// attestation names by hash, and a verifier passes the profile that manifest
// selects into Verify -- an attestation that named its own suite could name
// one the manifest does not.
//
// The own public share is the attesting holder's signed claim; nothing here
// checks it against the share the holder holds. Each holder, before signing
// its acceptance of a certificate, compares the own public share the
// certificate records for its seat with the share it holds. No check relies
// on another seat's recorded share: the holders' equal library session ids
// and a self-test by every minimal quorum establish that the shares are of
// one sharing of the key.
type KeyAttestation struct {
	Version             uint64 // KeyAttestationVersion = 1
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
	// OwnPublicShare is the public part of the attesting signer's share, in
	// the share encoding of the account suite's key profile
	// (keyprofile.Profile.ValidatePublicShare).
	OwnPublicShare []byte
	// LibrarySessionID is the session id the signing library returned for
	// the run that produced the share: 32 bytes. Every holder of one run
	// reports the same value.
	LibrarySessionID []byte
	// BaseCertificateHash is the hash of the certificate whose state the
	// run started from. It is empty exactly when KeyEpoch is 0.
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
// refuses without a key profile. The account public key and the own public
// share are checked only by Verify, which is given the profile of the
// account's suite.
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
		Bytes(a.LibrarySessionID).
		String(a.BaseCertificateHash).
		Bytes(a.IdentityPublicKey).
		Int64(a.CreatedAtUnixMs).
		Finish()
}

// Verify checks, in this order: the version (ErrUnsupported); a non-nil
// signer id, account id and attempt id and a well-formed account manifest
// hash; that a profile is given (ErrUnsupported) and accepts the account
// public key and the own public share; that the seat is a valid seat name;
// that the library session id is 32 bytes; that the base certificate hash is
// empty exactly at key epoch 0 and well-formed otherwise; and that
// a.IdentitySignature stands over a.Canonical() under pub
// (ErrSignatureInvalid). Shape and content failures, and a nil a, wrap
// ErrInvalid.
//
// The profile is the one the account manifest's suite selects
// (keyprofile.For(manifest.Suite)): an attestation that chose its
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

	err = validateSharedKey(a.PublicKey, a.OwnPublicShare, profile)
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

// validateSharedKey checks that profile exists and accepts the account
// public key and the own public share.
func validateSharedKey(publicKey, ownPublicShare []byte, profile keyprofile.Profile) error {
	if profile == nil {
		return fmt.Errorf("%w: no key profile was supplied for the account's suite", ErrUnsupported)
	}

	err := profile.ValidatePublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("%w: attested public key: %w", ErrInvalid, err)
	}

	err = profile.ValidatePublicShare(ownPublicShare)
	if err != nil {
		return fmt.Errorf("%w: own public share: %w", ErrInvalid, err)
	}

	return nil
}

// validateHolding checks the seat, the library session id and the base
// certificate hash the key epoch requires.
func (a *KeyAttestation) validateHolding() error {
	err := ValidateSeat(a.Seat)
	if err != nil {
		return err
	}

	if len(a.LibrarySessionID) != librarySessionIDBytes {
		return fmt.Errorf("%w: library_session_id has %d bytes, want %d",
			ErrInvalid, len(a.LibrarySessionID), librarySessionIDBytes)
	}

	if a.KeyEpoch == 0 {
		if a.BaseCertificateHash != "" {
			return fmt.Errorf("%w: a key attestation at key epoch 0 names no base certificate", ErrInvalid)
		}

		return nil
	}

	if !validCanonicalHash(a.BaseCertificateHash) {
		return fmt.Errorf("%w: a key attestation at key epoch %d needs a well-formed base_certificate_hash",
			ErrInvalid, a.KeyEpoch)
	}

	return nil
}

// nilKeyAttestation is the disagreement AgreeOnKeyAttestations reports for a
// nil element.
const nilKeyAttestation = "nil attestation"

// AgreeOnKeyAttestations reports the first field on which the attestations
// disagree, among account_id, account_manifest_hash, key_epoch, attempt_id,
// public_key, address, library_session_id and base_certificate_hash, in that
// order, or "" and true when they agree on all of them.
//
// The signer, seat and own public share are deliberately not compared: they
// differ from holder to holder of one key. Version, time, identity key and
// signature describe how one attestation was produced, not the key it
// attests. An equal library session id is what ties the holders' shares to
// one run of the library.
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
	case !bytes.Equal(a.LibrarySessionID, b.LibrarySessionID):
		return "library_session_id"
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
