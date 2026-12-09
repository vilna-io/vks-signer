package api

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	"github.com/vilna-io/vks-signer/internal/app/statusservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
)

// pairingReader answers the status's pairing question from the pairing
// service's own status read.
type pairingReader struct{ service *pairingservice.Service }

func (r pairingReader) Read(ctx context.Context, principal auth.Principal) (statusservice.PairingState, error) {
	found, err := r.service.Status(ctx, principal)
	if err != nil {
		return statusservice.PairingState{}, err //nolint:wrapcheck // the service wraps it; this adapter only reshapes the answer
	}

	return statusservice.PairingState{State: found.State, Pending: found.Pending}, nil
}

// settingsReader answers the status's name question from the settings
// service's own status read.
type settingsReader struct{ service *settingsservice.Service }

func (r settingsReader) Read(ctx context.Context, principal auth.Principal) (statusservice.SettingsStatus, error) {
	found, err := r.service.Status(ctx, principal)
	if err != nil {
		return statusservice.SettingsStatus{}, err //nolint:wrapcheck // the service wraps it; this adapter only reshapes the answer
	}

	return statusservice.SettingsStatus{
		Name:          found.Name,
		HubName:       found.HubName,
		HubNameStatus: found.HubNameStatus,
	}, nil
}
