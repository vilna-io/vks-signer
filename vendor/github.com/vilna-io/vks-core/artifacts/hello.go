package artifacts

import (
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
)

// SignerHelloBodyVersion is the SignerHelloBody layout this package
// produces. Verify accepts only the layouts in signerHelloLayouts.
const SignerHelloBodyVersion uint64 = 2

// HubHelloBodyVersion is the HubHelloBody layout this package produces.
// Verify accepts only the layouts in hubHelloLayouts.
const HubHelloBodyVersion uint64 = 2

// The layouts each hello body's Verify accepts. A new layout is added beside
// the current one.
//
//nolint:gochecknoglobals // one accepted-layout list per hello format, read by Verify only
var (
	signerHelloLayouts = []uint64{SignerHelloBodyVersion}
	hubHelloLayouts    = []uint64{HubHelloBodyVersion}
)

// supportsHello reports whether a hello body declares a layout in layouts
// and a signer protocol this build supports.
func supportsHello(layouts []uint64, version uint64, protocolVersion protocol.SignerProtocolVersion) bool {
	return slices.Contains(layouts, version) && protocol.SupportsSignerProtocol(protocolVersion)
}

// SignerHelloBody binds a signer identity, a peer's nonce, and a session
// generation in one signed statement, together with the signer's release and
// capabilities. Callers must check the expected nonce and enforce session
// ordering; signature verification alone does neither. Release and
// Capabilities are compatibility signals, never authorization.
type SignerHelloBody struct {
	Version           uint64
	ProtocolVersion   protocol.SignerProtocolVersion
	SignerID          uuid.UUID
	HubID             uuid.UUID
	HubNonce          []byte
	SessionGeneration uint64
	SentAtUnixMs      int64
	Release           support.Release
	Capabilities      []support.Capability // ascending by byte order, unique
	IdentitySignature []byte               // over Canonical() under canonical.DomainSignerHello
}

// NewSignerHelloBody builds and signs a SignerHelloBody. Version and
// IdentitySignature are always the constructor's own, never the caller's.
// It refuses a release without a wire form and capabilities that are
// malformed, not strictly ascending by byte order, or more than
// support.MaxCapabilities; an empty list is allowed. The body keeps its own
// copy of capabilities.
func NewSignerHelloBody(
	priv identity.PrivateKey, signerID, hubID uuid.UUID, hubNonce []byte,
	sessionGeneration uint64, sentAtUnixMs int64,
	release support.Release, capabilities []support.Capability,
) (*SignerHelloBody, error) {
	b := &SignerHelloBody{
		Version:           SignerHelloBodyVersion,
		ProtocolVersion:   protocol.SignerProtocolV2,
		SignerID:          signerID,
		HubID:             hubID,
		HubNonce:          hubNonce,
		SessionGeneration: sessionGeneration,
		SentAtUnixMs:      sentAtUnixMs,
		Release:           release,
		Capabilities:      slices.Clone(capabilities),
		IdentitySignature: nil,
	}

	err := b.Validate()
	if err != nil {
		return nil, err
	}

	sig, err := identity.Sign(priv, canonical.DomainSignerHello, b.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing signer hello: %w", ErrInvalid, err)
	}

	b.IdentitySignature = sig

	return b, nil
}

// Validate checks b's layout, protocol and content, but not its signature. It
// returns ErrUnsupported for a layout or signer protocol this build does not
// support, and ErrInvalid for a release without a wire form or capabilities
// that are malformed, not strictly ascending by byte order, or more than
// support.MaxCapabilities. A caller that fills in the body without
// NewSignerHelloBody, for example because its key sits behind a signing
// function, calls Validate before signing Canonical() under
// canonical.DomainSignerHello. A receiver that rebuilds the body from
// transport fields may call it before Verify to refuse malformed content with
// ErrInvalid instead of a signature failure.
func (b *SignerHelloBody) Validate() error {
	if !supportsHello(signerHelloLayouts, b.Version, b.ProtocolVersion) {
		return fmt.Errorf(
			"%w: signer hello layout %d protocol %d is unsupported", ErrUnsupported, b.Version, b.ProtocolVersion)
	}

	err := b.Release.Validate()
	if err != nil {
		return fmt.Errorf("%w: signer hello release: %w", ErrInvalid, err)
	}

	return validateHelloCapabilities(b.Capabilities)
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
		String(b.Release.String()).
		Repeated(len(b.Capabilities), func(i int, sub *canonical.Encoder) {
			sub.String(string(b.Capabilities[i]))
		}).
		Finish()
}

// Verify checks the layout and protocol, then b.IdentitySignature against
// b.Canonical() under pub. It does not check the field contents; Validate
// does.
func (b *SignerHelloBody) Verify(pub identity.PublicKey) error {
	if !supportsHello(signerHelloLayouts, b.Version, b.ProtocolVersion) {
		return fmt.Errorf(
			"%w: signer hello layout %d protocol %d is unsupported", ErrUnsupported, b.Version, b.ProtocolVersion)
	}

	err := identity.Verify(pub, canonical.DomainSignerHello, b.Canonical(), b.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying signer hello: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// HubHelloBody carries a peer's signed identity and nonce, the hub's release
// and the support status the hub tells the signer. HubIdentityPublicKey is not
// a trust source: Verify requires a separately trusted public key. HubRelease
// and Support are compatibility signals, never authorization.
type HubHelloBody struct {
	Version              uint64
	ProtocolVersion      protocol.SignerProtocolVersion
	HubID                uuid.UUID
	SignerID             uuid.UUID
	HubIdentityPublicKey identity.PublicKey
	Nonce                []byte
	SentAtUnixMs         int64
	HubRelease           support.Release
	Support              support.Status
	IdentitySignature    []byte
}

// NewHubHelloBody builds and signs a HubHelloBody. Version and
// IdentitySignature are always the constructor's own, never the caller's.
// It refuses a hub release or latest release without a wire form, a state
// other than support.StateSupported and support.StateUpdateAvailable, a
// reason longer than support.MaxReasonBytes, a detail longer than
// support.MaxDetailBytes, and a reason or detail that is not valid UTF-8. It
// does not check that the reason is one support names.
func NewHubHelloBody(
	priv identity.PrivateKey, hubID, signerID uuid.UUID, hubPub identity.PublicKey,
	nonce []byte, sentAtUnixMs int64,
	hubRelease support.Release, status support.Status,
) (*HubHelloBody, error) {
	b := &HubHelloBody{
		Version:              HubHelloBodyVersion,
		ProtocolVersion:      protocol.SignerProtocolV2,
		HubID:                hubID,
		SignerID:             signerID,
		HubIdentityPublicKey: hubPub,
		Nonce:                nonce,
		SentAtUnixMs:         sentAtUnixMs,
		HubRelease:           hubRelease,
		Support:              status,
		IdentitySignature:    nil,
	}

	err := b.Validate()
	if err != nil {
		return nil, err
	}

	sig, err := identity.Sign(priv, canonical.DomainHubHello, b.Canonical())
	if err != nil {
		return nil, fmt.Errorf("%w: signing hub hello: %w", ErrInvalid, err)
	}

	b.IdentitySignature = sig

	return b, nil
}

// Validate checks b's layout, protocol and content, but not its signature. It
// returns ErrUnsupported for a layout or signer protocol this build does not
// support, and ErrInvalid for the content NewHubHelloBody refuses: a hub
// release or latest release without a wire form, a state other than
// support.StateSupported and support.StateUpdateAvailable, and a reason or
// detail that is too long or not valid UTF-8. A caller that fills in the body
// without NewHubHelloBody, for example because its key sits behind a signing
// function, calls Validate before signing Canonical() under
// canonical.DomainHubHello. A receiver that rebuilds the body from transport
// fields may call it before Verify to refuse malformed content with
// ErrInvalid instead of a signature failure.
func (b *HubHelloBody) Validate() error {
	if !supportsHello(hubHelloLayouts, b.Version, b.ProtocolVersion) {
		return fmt.Errorf(
			"%w: hub hello layout %d protocol %d is unsupported", ErrUnsupported, b.Version, b.ProtocolVersion)
	}

	return validateHubHelloSupport(b.HubRelease, b.Support)
}

// Canonical returns b's domain-independent canonical encoding, excluding
// IdentitySignature for the same reason SignerHelloBody.Canonical does.
// Field order below is the wire format: Version first, then the field order
// HubHelloBody declares, with Support's fields in the order support.Status
// declares them and UpdateRequired as 0 or 1.
func (b *HubHelloBody) Canonical() []byte {
	var updateRequired uint64
	if b.Support.UpdateRequired {
		updateRequired = 1
	}

	return canonical.New().
		Uint64(b.Version).
		Uint64(uint64(b.ProtocolVersion)).
		Bytes(b.HubID[:]).
		Bytes(b.SignerID[:]).
		Bytes(b.HubIdentityPublicKey).
		Bytes(b.Nonce).
		Int64(b.SentAtUnixMs).
		String(b.HubRelease.String()).
		Uint64(uint64(b.Support.State)).
		String(b.Support.LatestRelease.String()).
		Int64(b.Support.SupportedUntilUnixMs).
		Uint64(updateRequired).
		String(string(b.Support.Reason)).
		String(b.Support.Detail).
		Finish()
}

// Verify checks the layout and protocol, then b.IdentitySignature against
// b.Canonical() under pub. It does not check the field contents; Validate
// does.
func (b *HubHelloBody) Verify(pub identity.PublicKey) error {
	if !supportsHello(hubHelloLayouts, b.Version, b.ProtocolVersion) {
		return fmt.Errorf(
			"%w: hub hello layout %d protocol %d is unsupported", ErrUnsupported, b.Version, b.ProtocolVersion)
	}

	err := identity.Verify(pub, canonical.DomainHubHello, b.Canonical(), b.IdentitySignature)
	if err != nil {
		return fmt.Errorf("%w: verifying hub hello: %w", ErrSignatureInvalid, err)
	}

	return nil
}

// validateHelloCapabilities refuses capabilities a signer hello may not
// sign: more than support.MaxCapabilities, a malformed name, or a list that
// is not strictly ascending by byte order, which also rules out duplicates.
func validateHelloCapabilities(capabilities []support.Capability) error {
	if len(capabilities) > support.MaxCapabilities {
		return fmt.Errorf("%w: signer hello: %d capabilities exceed the limit of %d",
			ErrInvalid, len(capabilities), support.MaxCapabilities)
	}

	for i, capability := range capabilities {
		_, err := support.ParseCapability(string(capability))
		if err != nil {
			return fmt.Errorf("%w: signer hello capability: %w", ErrInvalid, err)
		}

		if i > 0 && capabilities[i-1] >= capability {
			return fmt.Errorf("%w: signer hello capabilities are not strictly ascending at %q",
				ErrInvalid, capability)
		}
	}

	return nil
}

// validateHubHelloSupport refuses a hub release and support status a hub
// hello may not sign.
func validateHubHelloSupport(hubRelease support.Release, status support.Status) error {
	err := hubRelease.Validate()
	if err != nil {
		return fmt.Errorf("%w: hub hello release: %w", ErrInvalid, err)
	}

	err = status.LatestRelease.Validate()
	if err != nil {
		return fmt.Errorf("%w: hub hello latest release: %w", ErrInvalid, err)
	}

	if status.State != support.StateSupported && status.State != support.StateUpdateAvailable {
		return fmt.Errorf("%w: hub hello support state %d is unknown", ErrInvalid, status.State)
	}

	if len(status.Reason) > support.MaxReasonBytes {
		return fmt.Errorf("%w: hub hello reason is longer than %d bytes", ErrInvalid, support.MaxReasonBytes)
	}

	if !utf8.ValidString(string(status.Reason)) {
		return fmt.Errorf("%w: hub hello reason is not valid UTF-8", ErrInvalid)
	}

	if len(status.Detail) > support.MaxDetailBytes {
		return fmt.Errorf("%w: hub hello detail is longer than %d bytes", ErrInvalid, support.MaxDetailBytes)
	}

	if !utf8.ValidString(status.Detail) {
		return fmt.Errorf("%w: hub hello detail is not valid UTF-8", ErrInvalid)
	}

	return nil
}
