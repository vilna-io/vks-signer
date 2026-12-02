package pairing_service_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The unpaired state crosses as a state with no projection rather than as a
// zero HubPairing: a zero projection would read as a Hub with no identity,
// which is not a thing this signer can be paired with.
func TestToGetRespCarriesAnUnpairedSignerAsAStateWithNoProjection(t *testing.T) {
	t.Parallel()

	mapper := pairingservice.NewRespMapper()

	unpaired := mapper.ToGetResp(pairing.StateUnpaired, nil)
	require.Equal(t, pairing.StateUnpaired, unpaired.State)
	require.Nil(t, unpaired.Committed)

	committed := committedPairing(t)

	paired := mapper.ToGetResp(pairing.StatePaired, committed)
	require.Equal(t, pairing.StatePaired, paired.State)
	require.NotNil(t, paired.Committed)
	require.Equal(t, committed.HubID.UUID(), paired.Committed.HubID)
	require.Equal(t, committed.Endpoint, paired.Committed.Endpoint)
}

// An API restart loses the in-memory attempt, and the projection says so with
// a nil Item rather than an empty enrollment nobody can confirm.
func TestToPendingRespCarriesTheAbsentAttemptAsANilItem(t *testing.T) {
	t.Parallel()

	require.Nil(t, pairingservice.NewRespMapper().ToPendingResp(nil).Item)
}
