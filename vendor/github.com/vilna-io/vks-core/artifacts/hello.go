package artifacts

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
)

// SignerHelloBodyVersion is the only SignerHelloBody.Version this package
// produces.
const SignerHelloBodyVersion uint64 = 1

// HubHelloBodyVersion is the only HubHelloBody.Version this package
// produces.
const HubHelloBodyVersion uint64 = 1

// SignerHelloBody binds a signer identity, a peer's nonce, and a session
// generation in one signed statement. Callers must check the expected nonce
// and enforce session ordering; signature verification alone does neither.
type SignerHelloBody struct {
	Version           uint64
	ProtocolVersion   protocol.SignerProtocolVersion
	SignerID          uuid.UUID
	HubID             uuid.UUID
	HubNonce          []byte
	SessionGeneration uint64
	SentAtUnixMs      int64
	IdentitySignature []byte // over Canonical() under canonical.DomainSignerHello
}

// NewSignerHelloBody builds and signs a SignerHelloBody. Version and
// IdentitySignature are always the constructor's own, never the caller's.
func NewSignerHelloBody(
	priv identity.PrivateKey, signerID, hubID uuid.UUID, hubNonce []byte,
	sessionGeneration uint64, sentAtUnixMs int64,
) (*SignerHelloBody, error) {
	b := &SignerHelloBody{
		Version:           SignerHelloBodyVersion,
		ProtocolVersion:   protocol.SignerProtocolV1,
		SignerID:          signerID,
		HubID:             hubID,
		HubNonce:          hubNonce,
		SessionGeneration: sessionGeneration,
		SentAtUnixMs:      sentAtUnixMs,
		IdentitySignature: nil,
	}

	sig, err := identity.Sign(priv, canonical.DomainSignerHello, b.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing signer hello: %w", ErrInvalid, err)
	}

	b.IdentitySignature = sig

	return b, nil
}

// Canonical returns b's domain-independent encoding in declaration order,
// excluding IdentitySignature. Field order and widths are part of the format.
func (b *SignerHelloBody) Canonical() []byte {
	return canonical.New().
		Uint64(b.Version).
		Uint64(uint64(b.ProtocolVersion)).
		Bytes(b.SignerID[:]).
		Bytes(b.HubID[:]).
		Bytes(b.HubNonce).
		Uint64(b.SessionGeneration).
		Int64(b.SentAtUnixMs).
		Finish()
}

// Verify checks b.IdentitySignature against b.Canonical() under pub.
func (b *SignerHelloBody) Verify(pub identity.PublicKey) error {
	if b.Version != SignerHelloBodyVersion || b.ProtocolVersion != protocol.SignerProtocolV1 {
		return fmt.Errorf(
			"%w: signer hello layout %d protocol %d is unsupported", ErrUnsupported, b.Version, b.ProtocolVersion)
	}

	err := identity.Verify(pub, canonical.DomainSignerHello, b.Canonical(), b.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying signer hello: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// HubHelloBody carries a peer's signed identity and nonce. HubIdentityPublicKey
// is not a trust source: Verify requires a separately trusted public key.
type HubHelloBody struct {
	Version              uint64
	ProtocolVersion      protocol.SignerProtocolVersion
	HubID                uuid.UUID
	SignerID             uuid.UUID
	HubIdentityPublicKey identity.PublicKey
	Nonce                []byte
	SentAtUnixMs         int64
	IdentitySignature    []byte
}

// NewHubHelloBody builds and signs a HubHelloBody. Version and
// IdentitySignature are always the constructor's own, never the caller's.
func NewHubHelloBody(
	priv identity.PrivateKey, hubID, signerID uuid.UUID, hubPub identity.PublicKey,
	nonce []byte, sentAtUnixMs int64,
) (*HubHelloBody, error) {
	b := &HubHelloBody{
		Version:              HubHelloBodyVersion,
		ProtocolVersion:      protocol.SignerProtocolV1,
		HubID:                hubID,
		SignerID:             signerID,
		HubIdentityPublicKey: hubPub,
		Nonce:                nonce,
		SentAtUnixMs:         sentAtUnixMs,
		IdentitySignature:    nil,
	}

	sig, err := identity.Sign(priv, canonical.DomainHubHello, b.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing hub hello: %w", ErrInvalid, err)
	}

	b.IdentitySignature = sig

	return b, nil
}

// Canonical returns b's domain-independent canonical encoding, excluding
// IdentitySignature for the same reason SignerHelloBody.Canonical does.
// Field order below is the wire format: Version first, then the field order
// HubHelloBody declares.
func (b *HubHelloBody) Canonical() []byte {
	return canonical.New().
		Uint64(b.Version).
		Uint64(uint64(b.ProtocolVersion)).
		Bytes(b.HubID[:]).
		Bytes(b.SignerID[:]).
		Bytes(b.HubIdentityPublicKey).
		Bytes(b.Nonce).
		Int64(b.SentAtUnixMs).
		Finish()
}

// Verify checks b.IdentitySignature against b.Canonical() under pub.
func (b *HubHelloBody) Verify(pub identity.PublicKey) error {
	if b.Version != HubHelloBodyVersion || b.ProtocolVersion != protocol.SignerProtocolV1 {
		return fmt.Errorf(
			"%w: hub hello layout %d protocol %d is unsupported", ErrUnsupported, b.Version, b.ProtocolVersion)
	}

	err := identity.Verify(pub, canonical.DomainHubHello, b.Canonical(), b.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying hub hello: %w", ErrSignatureInvalid, err)
	}

	return nil
}
