package vault_service_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	vaultservice "github.com/vilna-io/vks-signer/internal/app/vault_service"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The manager's verdict crosses the boundary as the word the route fixed, and
// the parse is what turns it into a decision this service may act on. A word
// the domain does not declare is refused here rather than compared against a
// stored verdict, where "different" would read as a conflict.
func TestToDecisionParsesTheVerdictAndRefusesAnyOtherWord(t *testing.T) {
	t.Parallel()

	mapper := vaultservice.NewDomainMapper()

	for _, verdict := range vault.DecisionValues() {
		decision, err := mapper.ToDecision(vaultservice.DecideDTO{Decision: string(verdict)})
		require.NoError(t, err)
		require.Equal(t, verdict, decision)
	}

	_, err := mapper.ToDecision(vaultservice.DecideDTO{Decision: "MAYBE"})
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.VaultDecisionInvalid)
}

// The empty filter is the whole collection rather than a vault in no state:
// the domain declares no empty state, so nothing else can mean it.
func TestToFilterReadsAnEmptyStateAsTheWholeCollection(t *testing.T) {
	t.Parallel()

	mapper := vaultservice.NewDomainMapper()

	state, err := mapper.ToFilter(vaultservice.Filter{})
	require.NoError(t, err)
	require.Empty(t, state)

	state, err = mapper.ToFilter(vaultservice.Filter{States: []string{string(vault.StateInvited)}})
	require.NoError(t, err)
	require.Equal(t, []vault.State{vault.StateInvited}, state)

	_, err = mapper.ToFilter(vaultservice.Filter{States: []string{"not_a_state"}})
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.VaultStateInvalid)
}
