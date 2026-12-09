package encode_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The paired arm depends on an invariant it does not own: HubResp holds a
// committed projection exactly when the state is paired. What a caller that
// violates it gets back is backend.failure, not a nil dereference inside the
// generated router.
func TestToHubPairingResponseAnswersBackendFailureRatherThanPanicking(t *testing.T) {
	t.Parallel()

	var (
		response *oas.HubPairingResponse
		err      error
	)

	require.NotPanics(t, func() {
		response, err = encode.ToHubPairingResponse(pairingservice.HubResp{State: pairing.StatePaired})
	})

	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, response)
}

// The committed row wins over a pending attempt, a pending attempt over an
// unpaired signer shows as pending confirmation, and neither is unpaired.
func TestToHubPairingResponseChoosesTheVariantTheStateSelects(t *testing.T) {
	t.Parallel()

	committed := view.HubPairingView{}
	pending := view.PendingHubPairingView{}

	paired, err := encode.ToHubPairingResponse(pairingservice.HubResp{
		State: pairing.StatePaired, Committed: &committed, Pending: &pending,
	})
	require.NoError(t, err)
	_, isPaired := paired.Item.GetPairedHubPairing()
	require.True(t, isPaired, "the committed pairing must win over a pending attempt")

	waiting, err := encode.ToHubPairingResponse(pairingservice.HubResp{
		State: pairing.StateUnpaired, Pending: &pending,
	})
	require.NoError(t, err)
	_, isPending := waiting.Item.GetPendingHubPairing()
	require.True(t, isPending)

	none, err := encode.ToHubPairingResponse(pairingservice.HubResp{State: pairing.StateUnpaired})
	require.NoError(t, err)
	_, isUnpaired := none.Item.GetUnpairedHubPairing()
	require.True(t, isUnpaired)
}
