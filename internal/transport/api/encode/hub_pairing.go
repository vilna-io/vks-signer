package encode

import (
	"net/url"

	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ToPairedHubPairing renders the committed relationship.
func ToPairedHubPairing(value view.HubPairingView) oas.PairedHubPairing {
	return oas.PairedHubPairing{
		State:               oas.PairedHubPairingStatePaired,
		HubID:               value.HubID,
		IdentityPublicKey:   value.IdentityPublicKey,
		IdentityFingerprint: oas.Fingerprint(value.IdentityFingerprint),
		Endpoint:            endpointURI(value.Endpoint),
		PairedAt:            value.PairedAt,
	}
}

// ToPendingHubPairing renders the one in-memory attempt, challenge included:
// the manager reads it to confirm the Hub's identity out of band.
func ToPendingHubPairing(value view.PendingHubPairingView) oas.PendingHubPairing {
	return oas.PendingHubPairing{
		State:               oas.PendingHubPairingStatePendingConfirmation,
		HubID:               value.HubID,
		IdentityPublicKey:   value.IdentityPublicKey,
		IdentityFingerprint: oas.Fingerprint(value.IdentityFingerprint),
		Challenge:           oas.EnrollmentChallenge(value.Challenge),
		Endpoint:            endpointURI(value.Endpoint),
		ExpiresAt:           value.ExpiresAt,
	}
}

// relayScheme names how a relay endpoint is reached. The signer runtime dials
// it as a gRPC stream over TLS, which is what this spells.
const relayScheme = "grpcs"

// endpointURI renders a relay address as the URI the contract's field type
// requires.
//
// What is stored and dialled is "host:port" — that is what the signer runtime
// needs and what the enrollment token carries. It is not a URI, and the
// contract declares this field as one: a conforming client parses it with
// url.ParseRequestURI, which accepts only an absolute URI or an absolute path,
// so an authority-only reference ("//host:port") is read back as a path with
// no host at all. A scheme is therefore not decoration here; without one the
// value does not survive its own contract.
//
// grpcs is chosen because it says what the endpoint is: the hub's relay
// listener is gRPC with TLS. Nothing consumes the scheme — the runtime dials
// the authority — so it is a label for the manager reading it, and the bare
// address stays the stored form.
func endpointURI(endpoint string) url.URL {
	return url.URL{Scheme: relayScheme, Host: endpoint}
}
