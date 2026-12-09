package encode

import (
	"net/url"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// ToHubPairingResponse chooses the sum variant the contract's discriminator
// selects. Which of the three the wire shows is hubPairingState's answer and
// nothing else's, so the item this endpoint returns and the projection the
// status endpoint reports cannot disagree about one signer. The invariant the
// service holds and this function relies on: committed is non-nil exactly
// when the state is paired, and the default arm is the fail-closed answer for
// a value the enumeration does not declare.
//
// The paired arm still checks Committed before dereferencing it: the
// invariant spans two packages, and a caller that reached here paired with no
// projection has a bug worth answering as backend.failure rather than as a nil
// dereference inside the generated router.
func ToHubPairingResponse(value pairingservice.HubResp) (*oas.HubPairingResponse, error) {
	switch hubPairingState(value.State, attempt(value.Pending != nil)) {
	case oas.HubPairingStatePaired:
		if value.Committed == nil {
			return nil, werr.Wrapf(
				errorz.BackendFailure,
				"the Hub pairing read reported paired with no committed projection",
			)
		}

		return &oas.HubPairingResponse{
			Item: oas.NewPairedHubPairingHubPairing(ToPairedHubPairing(*value.Committed)),
		}, nil
	case oas.HubPairingStatePendingConfirmation:
		return &oas.HubPairingResponse{
			Item: oas.NewPendingHubPairingHubPairing(ToPendingHubPairing(*value.Pending)),
		}, nil
	case oas.HubPairingStateUnpaired:
		fallthrough
	default:
		return &oas.HubPairingResponse{
			Item: oas.NewUnpairedHubPairingHubPairing(
				oas.UnpairedHubPairing{State: oas.UnpairedHubPairingStateUnpaired}),
		}, nil
	}
}

// ToConfirmedHubPairing renders the pairing a confirmation just committed.
func ToConfirmedHubPairing(value view.HubPairingView) *oas.HubPairingResponse {
	return &oas.HubPairingResponse{Item: oas.NewPairedHubPairingHubPairing(ToPairedHubPairing(value))}
}

// ToBeginHubPairingResponse renders the attempt a begin just published.
func ToBeginHubPairingResponse(value view.PendingHubPairingView) *oas.BeginHubPairingResponse {
	return &oas.BeginHubPairingResponse{Item: ToPendingHubPairing(value)}
}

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
