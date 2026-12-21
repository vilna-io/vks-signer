package relaytest

import (
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// VerifySignerHello is the check a conforming Hub makes on a signer hello: it
// rebuilds the signed body from the wire fields, release and capabilities
// included, in the order they were sent, and verifies it under the signer's
// identity key. A hello whose wire fields differ from what was signed does
// not verify.
func VerifySignerHello(wire *relayv1.SignerHello, signer identity.PublicKey) error {
	signerID, err := uuid.FromBytes(wire.GetSignerId())
	if err != nil {
		return werr.Wrapf(err, "reading the signer id")
	}

	hubID, err := uuid.FromBytes(wire.GetHubId())
	if err != nil {
		return werr.Wrapf(err, "reading the hub id")
	}

	release, err := support.ParseRelease(wire.GetReleaseVersion())
	if err != nil {
		return werr.Wrapf(err, "reading the release")
	}

	capabilities := make([]support.Capability, 0, len(wire.GetCapabilities()))

	for _, name := range wire.GetCapabilities() {
		capability, parseErr := support.ParseCapability(name)
		if parseErr != nil {
			return werr.Wrapf(parseErr, "reading a capability")
		}

		capabilities = append(capabilities, capability)
	}

	body := artifacts.SignerHelloBody{
		Version:           artifacts.SignerHelloBodyVersion,
		ProtocolVersion:   protocol.SignerProtocolVersion(wire.GetProtocolVersion()),
		SignerID:          signerID,
		HubID:             hubID,
		HubNonce:          wire.GetHubNonce(),
		SessionGeneration: wire.GetSessionGeneration(),
		SentAtUnixMs:      wire.GetSentAtUnixMs(),
		Release:           release,
		Capabilities:      capabilities,
		IdentitySignature: wire.GetIdentitySignature(),
	}

	err = body.Validate()
	if err != nil {
		return werr.Wrapf(err, "validating the signer hello")
	}

	err = body.Verify(signer)
	if err != nil {
		return werr.Wrapf(err, "verifying the signer hello")
	}

	return nil
}

// HubHelloFrame renders a product-shaped Hub hello onto the wire, the Hub's
// release and support status included. The production adapter only decodes
// this direction, so there is no encoder to borrow.
func HubHelloFrame(hello pairing.HubHello) *relayv1.HubFrame {
	hubID := hello.HubID.UUID()
	signerID := hello.SignerID.UUID()

	frame := &relayv1.HubFrame{}
	frame.SetHubHello(relayv1.HubHello_builder{
		HubId:                hubID[:],
		SignerId:             signerID[:],
		HubIdentityPublicKey: hello.HubIdentityPublicKey,
		Nonce:                hello.Nonce,
		SentAtUnixMs:         new(hello.SentAtUnixMs),
		ProtocolVersion:      new(uint64(hello.ProtocolVersion)),
		IdentitySignature:    hello.IdentitySignature,
		SignerName:           new(hello.SignerName),
		SignerNameStatus:     signerNameStatusOnTheWire(hello.SignerNameStatus).Enum(),
		HubReleaseVersion:    new(hello.HubRelease.String()),
		Support: relayv1.SupportStatus_builder{
			State:                relayv1.SupportState(hello.Support.State).Enum(),
			LatestRelease:        new(hello.Support.LatestRelease.String()),
			SupportedUntilUnixMs: new(hello.Support.SupportedUntilUnixMs),
			UpdateRequired:       new(hello.Support.UpdateRequired),
			Reason:               new(string(hello.Support.Reason)),
			Detail:               new(hello.Support.Detail),
		}.Build(),
	}.Build())

	return frame
}

// UpdateRequiredFrame renders a product-shaped refusal onto the wire, as a
// Hub sends it in place of its hello. Like HubHelloFrame, it exists because
// the production adapter only decodes this direction.
func UpdateRequiredFrame(refusal pairing.UpdateRequired) *relayv1.HubFrame {
	hubID := refusal.HubID.UUID()
	signerID := refusal.SignerID.UUID()

	frame := &relayv1.HubFrame{}
	frame.SetUpdateRequired(relayv1.UpdateRequired_builder{
		HubId:             hubID[:],
		SignerId:          signerID[:],
		HelloNonce:        refusal.HelloNonce,
		MinimumRelease:    new(refusal.MinimumRelease.String()),
		Reason:            new(string(refusal.Reason)),
		Detail:            new(refusal.Detail),
		SentAtUnixMs:      new(refusal.SentAtUnixMs),
		IdentitySignature: refusal.IdentitySignature,
	}.Build())

	return frame
}

// signerNameStatusOnTheWire is the one place a test speaks the contract's
// name-status enum: the production adapter only ever decodes it.
func signerNameStatusOnTheWire(status pairing.SignerNameStatus) relayv1.SignerNameStatus {
	switch status {
	case pairing.SignerNameAccepted:
		return relayv1.SignerNameStatus_SIGNER_NAME_STATUS_ACCEPTED
	case pairing.SignerNameConflict:
		return relayv1.SignerNameStatus_SIGNER_NAME_STATUS_CONFLICT
	case pairing.SignerNameUnspecified:
		return relayv1.SignerNameStatus_SIGNER_NAME_STATUS_UNSPECIFIED
	}

	return relayv1.SignerNameStatus_SIGNER_NAME_STATUS_UNSPECIFIED
}
