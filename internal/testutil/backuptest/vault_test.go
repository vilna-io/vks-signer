//nolint:testpackage // the lineages each party holds are unexported.
package backuptest

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
)

// A first version with seats is held by every party with the acceptances of
// all of them, so the lineage a newcomer is invited on, from that first
// version, verifies with the successor it leads to.
func TestAFirstVersionWithSeatsIsHeldWithItsAcceptances(t *testing.T) {
	t.Parallel()

	parties := NewParties(t, 4)
	holders, newcomer := parties[:3], parties[3]
	first := FirstVersionV2(t, holders, AnyTwo(holders))

	require.Equal(t, artifacts.VaultManifestVersion2, first.Version)
	require.Equal(t, artifacts.ChangeCreated, first.Change)

	for _, holder := range holders {
		seat, seated := first.SeatOf(holder.ID.UUID())
		require.True(t, seated)
		require.NoError(t, artifacts.ValidateSeat(seat))

		lineage, held := holder.lineages.lineageOf(first.Hash())
		require.True(t, held)
		require.Len(t, lineage, 1)
		require.Len(t, lineage[0].Acceptances, len(holders))
		require.NoError(t, lineage[0].VerifyAcceptances())
	}

	entry := Successor(t, first, holders[:2], newcomer, holders[2].ID)

	invited, ok := newcomer.lineages.invitation(entry.Manifest.Hash())
	require.True(t, ok)
	require.NoError(t, artifacts.VerifyLineage(append(invited, entry)))
}
