package handlers

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// hubPairingItem's paired arm depends on an invariant it does not own:
// pairingservice.GetResp's own doc comment declares Committed non-nil exactly
// when State is paired. This is the test for what a caller of PairingService
// that violates it gets back — the case view.NewHubPairing used to absorb
// (an absent pairing projects to the zero value rather than panicking) before
// this mapping moved into the transport layer without that net. It must
// answer backend.failure, not panic.
func TestHubPairingItemAnswersBackendFailureRatherThanPanicking(t *testing.T) {
	t.Parallel()

	found := pairingservice.GetResp{State: pairing.StatePaired}

	var (
		item oas.HubPairing
		err  error
	)

	require.NotPanics(t, func() {
		item, err = hubPairingItem(found, pairingservice.PendingResp{})
	})

	require.Error(t, err)
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Equal(t, oas.HubPairing{}, item)
}
