package signer

import (
	"slices"

	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Identity is the public half of this signer's process identity. It is safe
// to print and is what the local API returns for the signer identity view.
type Identity struct {
	SignerID              ids.SignerID
	PartyName             string
	IdentityPublicKey     identity.PublicKey
	EncryptionPublicKey   envelope.EncryptionPublicKey
	IdentityFingerprint   identity.Fingerprint
	EncryptionFingerprint identity.Fingerprint
	CreatedAtUnixMs       int64
}

// Clone returns a deep copy of this signer's safe public identity view.
func (i Identity) Clone() Identity {
	i.IdentityPublicKey = slices.Clone(i.IdentityPublicKey)
	i.EncryptionPublicKey = slices.Clone(i.EncryptionPublicKey)

	return i
}

// EnrollmentChallengeCanonical is the canonical enrollment challenge body.
type EnrollmentChallengeCanonical []byte

// VaultDecisionCanonical is the canonical vault acceptance body.
type VaultDecisionCanonical []byte

// TransactionDecisionCanonical is the canonical transaction approval body.
type TransactionDecisionCanonical []byte

// SessionHelloCanonical is the canonical signer hello body.
type SessionHelloCanonical []byte

// CertificateAcceptanceCanonical is the canonical certificate-acceptance body.
// It is the signer process's own decision surface: accepting an account
// certificate is not a manager action and never travels through the API.
type CertificateAcceptanceCanonical []byte

// DKGAttestationCanonical is the canonical DKG-result attestation body. Like
// the certificate acceptance it is the signer process's own: an attestation is
// what a finished key generation produced, never a manager decision.
type DKGAttestationCanonical []byte

// ActivationAttestationCanonical is the canonical activation-attestation body,
// signed by every quorum member that took part in a self-test.
type ActivationAttestationCanonical []byte

// AuditEventCanonical is the canonical audit-event body. It is a distinct type
// for the same reason every sibling above is: the custodian signs a named
// domain per method, and a shared []byte would let a caller have one domain's
// bytes signed under another's separator.
type AuditEventCanonical []byte

// MaterialBinding is every persisted axis authenticated with an account
// share. A caller cannot ask the material custodian to decrypt with arbitrary
// AAD.
type MaterialBinding struct {
	AccountID      ids.AccountID
	KeyEpoch       uint64
	Suite          protocol.Suite
	BackendVersion string
}

// RecoveryKeyBinding is every persisted axis authenticated with a sealed
// recovery private key besides the signer itself: the vault the key was
// issued for and its issue number there. A caller cannot ask the recovery
// custodian to open under any other binding.
type RecoveryKeyBinding struct {
	VaultID ids.VaultID
	Issue   uint64
}
