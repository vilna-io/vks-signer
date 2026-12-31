package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
)

// CertificateStoredVersion is the only CertificateStored.Version this
// package produces and accepts.
const CertificateStoredVersion uint64 = 1

// CertificateStored is a node's signed statement that it verified the final
// certificate CertificateHash of AccountID at KeyEpoch -- the certificate
// with every holder's acceptance -- and stored it. It claims nothing about a
// share. Its only use is to tell the hub not to send that certificate to the
// node again; it is never evidence of a key or of a version.
//
// The node signs it with its identity key only after the final certificate
// passed VerifySuccessor against its predecessor, or Verify for a first
// certificate or a base certificate it receives as a new holder, and the
// certificate file is durably stored. A reader decodes it, checks that
// SignerID is the signer it expects, verifies it under the identity key it
// holds for that signer and compares AccountID, KeyEpoch and CertificateHash
// with a certificate it holds as final; a draft and its final certificate
// share one hash, so a statement counts only for a final one. The statement
// binds one signer, one account and one certificate: a replay repeats a true
// fact and changes nothing.
type CertificateStored struct {
	Version           uint64
	SignerID          uuid.UUID
	AccountID         uuid.UUID
	KeyEpoch          uint64
	CertificateHash   string
	CreatedAtUnixMs   int64
	IdentitySignature []byte
}

// NewCertificateStored builds and signs a CertificateStored from the values
// stored carries. Version and IdentitySignature are always the constructor's
// own. It refuses with ErrInvalid, before signing, a nil signer or account id
// and a malformed certificate hash.
func NewCertificateStored(priv identity.PrivateKey, stored CertificateStored) (*CertificateStored, error) {
	err := stored.validateFields()
	if err != nil {
		return nil, err
	}

	stored.Version = CertificateStoredVersion
	stored.IdentitySignature = nil

	sig, err := identity.Sign(priv, canonical.DomainCertificateStored, stored.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing a certificate stored statement: %w", ErrInvalid, err)
	}

	stored.IdentitySignature = sig

	return &stored, nil
}

// Canonical returns s's canonical encoding without IdentitySignature, which
// stands over these bytes: six fields in declaration order, 134 bytes. It
// must not be called on a nil s.
func (s *CertificateStored) Canonical() []byte {
	return canonical.New().
		Uint64(s.Version).
		Bytes(s.SignerID[:]).
		Bytes(s.AccountID[:]).
		Uint64(s.KeyEpoch).
		String(s.CertificateHash).
		Int64(s.CreatedAtUnixMs).
		Finish()
}

// Verify checks, in this order: the version (ErrUnsupported); a non-nil
// signer id and account id and a well-formed certificate hash (ErrInvalid);
// and that s.IdentitySignature stands over s.Canonical() under pub
// (ErrSignatureInvalid). A nil s wraps ErrInvalid.
func (s *CertificateStored) Verify(pub identity.PublicKey) error {
	if s == nil {
		return fmt.Errorf("%w: no certificate stored statement", ErrInvalid)
	}

	if s.Version != CertificateStoredVersion {
		return fmt.Errorf("%w: certificate stored version %d, want %d",
			ErrUnsupported, s.Version, CertificateStoredVersion)
	}

	err := s.validateFields()
	if err != nil {
		return err
	}

	err = identity.Verify(pub, canonical.DomainCertificateStored, s.Canonical(), s.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying a certificate stored statement: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// validateFields checks the signer and account ids and the shape of the
// certificate hash.
func (s *CertificateStored) validateFields() error {
	if s.SignerID == uuid.Nil {
		return fmt.Errorf("%w: signer_id is required", ErrInvalid)
	}

	if s.AccountID == uuid.Nil {
		return fmt.Errorf("%w: account_id is required", ErrInvalid)
	}

	if !validCanonicalHash(s.CertificateHash) {
		return fmt.Errorf("%w: certificate_hash is malformed", ErrInvalid)
	}

	return nil
}
