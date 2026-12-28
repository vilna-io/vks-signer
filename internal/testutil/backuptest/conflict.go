package backuptest

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// StoreConflict records in database what self records when a hub shows it
// conflicting as final: a version of self's vault, every participant's
// acceptance on it, at a depth self's chain reaches and other than self's
// own version there, following self's version one lower. In one unit, the
// vault row locked first, as the node records it: the holders conflicting
// removed from the version it follows are recorded as removed, self's seat
// is given up when it is one of them, and the conflict between self's own
// version of the depth and conflicting is recorded. The chain does not move.
//
// As the product, it refuses (fails the test) a node that no longer holds
// its seat and a vault holding as many conflicts as the node keeps.
//
// conflicting is typically a second Successor of the version self's own
// successor follows, giving the same seat to another newcomer.
func StoreConflict(t *testing.T, database *pgtest.Database, self Party, conflicting artifacts.LineageEntry) {
	t.Helper()

	require.NoError(t, conflicting.VerifyAcceptances())

	instant := now()
	pool := database.Pool(t, pgtest.Owner, storeConnections)
	defer pool.Close()

	handle := postgres.NewHandle(pool)
	vaultID := ids.VaultID(conflicting.Manifest.VaultID)
	hash := conflicting.Manifest.Hash()
	depth := conflicting.Manifest.Sequence

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		vaults := postgres.NewVaultRepo(handle)
		versions := postgres.NewVaultVersionRepo(handle)

		row, found, err := vaults.GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)
		require.True(t, found, "party %s holds no row of the vault", self.ID)
		require.Equal(t, vault.MembershipMember, row.Membership,
			"party %s gave up its seat and records no conflict", self.ID)

		memory, err := versions.LoadMemory(ctx, vaultID)
		require.NoError(t, err)

		current, onChain := memory.CurrentFinal()
		require.True(t, onChain, "the node's chain of the vault reaches no final version")
		require.True(t, seated(current.Manifest, self.ID),
			"party %s holds no seat in its current final version", self.ID)
		require.Less(t, len(memory.Conflicts), vault.MaxConflictsPerVault,
			"the vault holds as many conflicts as the node keeps")
		require.True(t, depth >= 1 && depth <= current.Sequence, "the chain does not reach the conflicting depth")

		own, previous := memory.Chain[depth], memory.Chain[depth-1]
		require.NotEqual(t, hash, own.VaultHash, "the version is the node's own final version")
		require.NotNil(t, own.Entry)
		require.Equal(t, previous.VaultHash, conflicting.Manifest.PreviousVaultHash)
		require.NoError(t, artifacts.CheckSuccessor(previous.Manifest, conflicting.Manifest))

		removed := removedBy(previous.Manifest, conflicting.Manifest)

		require.NoError(t, versions.AddRemoved(ctx, vaultID, removed, instant))

		if slices.ContainsFunc(removed, func(gone vault.RemovedParticipant) bool { return gone.SignerID == self.ID }) {
			_, err = vaults.SetMembership(ctx, vaultID, vault.MembershipReplaced, instant)
			require.NoError(t, err)
		}

		inserted, err := versions.InsertConflict(ctx, vaultID, vault.Conflict{
			OwnVaultHash: own.VaultHash, ConflictingVaultHash: hash, Own: *own.Entry, Conflicting: conflicting,
			RecordedAt: instant,
		})
		require.NoError(t, err)
		require.True(t, inserted, "the conflict was recorded already")

		return nil
	}))
}
