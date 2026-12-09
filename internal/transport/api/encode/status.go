package encode

import (
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// ToStatusResponse spells the assembled status: readiness from the draining
// fact, and the Hub pairing from the two facts the wire's three-valued state is
// projected from.
func ToStatusResponse(value statusservice.StatusResp) *oas.StatusResponse {
	state := oas.APIStateReady
	if value.Draining {
		state = oas.APIStateDraining
	}

	return &oas.StatusResponse{
		Item: oas.Status{
			State:                 state,
			SignerID:              value.SignerID,
			Name:                  value.Name,
			IdentityFingerprint:   oas.Fingerprint(value.IdentityFingerprint),
			EncryptionFingerprint: oas.Fingerprint(value.EncryptionFingerprint),
			PairingState:          hubPairingState(value.PairingState, attempt(value.PairingPending)),
			HubName:               value.HubName,
			HubNameStatus:         oas.HubNameStatus(value.HubNameStatus),
			ObservedAt:            value.ObservedAt,
		},
	}
}

// attempt is whether this process holds an enrollment attempt in memory.
type attempt bool

// hubPairingState maps the pairing's explicit state plus this process's one
// in-memory attempt onto the contract's enumeration. The stored state knows
// only paired and unpaired: pending_confirmation is what a pending attempt
// over an unpaired signer looks like from the wire, and it is read from
// memory rather than storage because that is the only place it exists — an
// API restart loses it, which is exactly what this projection then reports.
// The trailing return is the fail-closed answer for a value outside the
// declared two, which the service cannot produce.
func hubPairingState(state pairing.State, pending attempt) oas.HubPairingState {
	switch state {
	case pairing.StatePaired:
		return oas.HubPairingStatePaired
	case pairing.StateUnpaired:
		if pending {
			return oas.HubPairingStatePendingConfirmation
		}

		return oas.HubPairingStateUnpaired
	}

	return oas.HubPairingStateUnpaired
}
