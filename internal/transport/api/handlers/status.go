package handlers

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
)

// Lifecycle is the process state a manager sees while the API is stopping.
// The HTTP task withdraws it at the same moment it withdraws probe readiness,
// so the routing delay — during which the server keeps answering — is visible
// to a client rather than only to an orchestrator.
type Lifecycle struct {
	draining atomic.Bool
}

func NewLifecycle() *Lifecycle {
	return &Lifecycle{draining: atomic.Bool{}}
}

// Drain moves the process to draining. It is one-way and safe to call from any
// goroutine, including more than once.
func (l *Lifecycle) Drain() {
	l.draining.Store(true)
}

func (l *Lifecycle) state() oas.APIState {
	if l.draining.Load() {
		return oas.APIStateDraining
	}

	return oas.APIStateReady
}

// GetStatus reports readiness, identity fingerprints, the signer's own name
// with the Hub's answer about it, and the Hub pairing state.
// Every read is made per request rather than cached: a status
// answered from a snapshot is a status that can be wrong at exactly the moment
// someone asks.
//
// ObservedAt is read from the wall clock here rather than through a clock
// seam, and it is the one timestamp in this process that may be: nothing
// branches on it, no row stores it and no artifact binds it. It says when this
// answer was assembled, so a value from anywhere but the moment of assembly
// would be a wrong answer rather than a controllable one.
func (h *Handler) GetStatus(ctx context.Context,
	_ oas.GetStatusParams,
) (oas.GetStatusRes, error) {
	found, err := h.pairing.Status(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "reading Hub pairing")
	}

	metadata, err := h.identity.Metadata(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "reading signer identity")
	}

	settings, err := h.settings.Status(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "reading signer settings")
	}

	return &oas.StatusResponse{
		Item: oas.Status{
			State:                 h.lifecycle.state(),
			SignerID:              metadata.SignerID.UUID(),
			Name:                  settings.Name,
			IdentityFingerprint:   oas.Fingerprint(metadata.IdentityFingerprint),
			EncryptionFingerprint: oas.Fingerprint(metadata.EncryptionFingerprint),
			PairingState:          hubPairingState(found),
			HubName:               settings.HubName,
			HubNameStatus:         oas.HubNameStatus(settings.HubNameStatus),
			ObservedAt:            time.Now().UTC().Truncate(time.Millisecond),
		},
	}, nil
}

// hubPairingState maps the pairing's explicit state plus this process's one
// in-memory attempt onto the contract's enumeration. The stored state knows
// only paired and unpaired: pending_confirmation is what a pending attempt
// over an unpaired signer looks like from the wire, and it is read from
// memory rather than storage because that is the only place it exists — an
// API restart loses it, which is exactly what this projection then reports.
// The trailing return is the fail-closed answer for a value outside the
// declared two, which the service cannot produce.
func hubPairingState(status pairingservice.StatusResp) oas.HubPairingState {
	switch status.State {
	case pairing.StatePaired:
		return oas.HubPairingStatePaired
	case pairing.StateUnpaired:
		if status.Pending {
			return oas.HubPairingStatePendingConfirmation
		}

		return oas.HubPairingStateUnpaired
	}

	return oas.HubPairingStateUnpaired
}
