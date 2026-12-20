package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// EnrollmentChallengeVersion is the only EnrollmentChallenge.Version this
// package produces.
const EnrollmentChallengeVersion uint64 = 1

// EnrollmentChallenge binds an enrollment challenge to a signer's identity and
// encryption keys in one signature. EncryptionPublicKey uses []byte to avoid
// coupling this package to envelope's key type.
//
// Verify authenticates the signature against the supplied key, not the signer's
// identity. Callers must independently establish trust in that key and bind the
// challenge to the expected enrollment. Verifying against the bundle's own
// IdentityPublicKey alone does not establish trust.
type EnrollmentChallenge struct {
	Version             uint64
	ProtocolVersion     protocol.SignerProtocolVersion
	SignerID            uuid.UUID
	HubID               uuid.UUID
	Challenge           []byte
	IdentityPublicKey   identity.PublicKey
	EncryptionPublicKey []byte // X25519, 32 bytes; []byte so artifacts does not import envelope
	SignedAtUnixMs      int64
	IdentitySignature   []byte
}

// NewEnrollmentChallenge builds and signs an EnrollmentChallenge. Version and
// IdentitySignature are always the constructor's own, never the caller's.
func NewEnrollmentChallenge(
	priv identity.PrivateKey, signerID, hubID uuid.UUID, challenge []byte,
	identityPub identity.PublicKey, encryptionPub []byte, signedAtUnixMs int64,
) (*EnrollmentChallenge, error) {
	a := &EnrollmentChallenge{
		Version:             EnrollmentChallengeVersion,
		ProtocolVersion:     protocol.SignerProtocolV2,
		SignerID:            signerID,
		HubID:               hubID,
		Challenge:           challenge,
		IdentityPublicKey:   identityPub,
		EncryptionPublicKey: encryptionPub,
		SignedAtUnixMs:      signedAtUnixMs,
		IdentitySignature:   nil,
	}

	sig, err := identity.Sign(priv, canonical.DomainEnrollmentChallenge, a.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing enrollment challenge: %w", ErrInvalid, err)
	}

	a.IdentitySignature = sig

	return a, nil
}

// Canonical returns e's domain-independent canonical encoding, excluding
// IdentitySignature: the signature stands over the canonical bytes of every
// other field, so including it here would be circular. Field order below is
// the wire format: Version first, then the field order EnrollmentChallenge
// declares -- both keys are covered, so neither can be substituted after
// signing without invalidating the signature.
func (e *EnrollmentChallenge) Canonical() []byte {
	return canonical.New().
		Uint64(e.Version).
		Uint64(uint64(e.ProtocolVersion)).
		Bytes(e.SignerID[:]).
		Bytes(e.HubID[:]).
		Bytes(e.Challenge).
		Bytes(e.IdentityPublicKey).
		Bytes(e.EncryptionPublicKey).
		Int64(e.SignedAtUnixMs).
		Finish()
}

// Verify checks e.IdentitySignature against e.Canonical() under pub. Callers
// almost always pass e.IdentityPublicKey itself -- see the type's doc
// comment for why that is not, by itself, a statement of trust.
func (e *EnrollmentChallenge) Verify(pub identity.PublicKey) error {
	if e.Version != EnrollmentChallengeVersion || !protocol.SupportsSignerProtocol(e.ProtocolVersion) {
		return fmt.Errorf(
			"%w: enrollment challenge layout %d protocol %d is unsupported",
			ErrUnsupported,
			e.Version,
			e.ProtocolVersion,
		)
	}

	err := identity.Verify(pub, canonical.DomainEnrollmentChallenge, e.Canonical(), e.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying enrollment challenge: %w", ErrSignatureInvalid, err)
	}

	return nil
}
