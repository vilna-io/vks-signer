package backuptest_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// Each first-version builder leaves the vault in the state it names, read
// back through the product's repository: a decision only on a decided row,
// signed by the node's identity over the version, no account, and the node's
// own identity stored. All four live in one node's database.
func TestTheFirstVersionBuildersStoreTheStatesTheyName(t *testing.T) {
	t.Parallel()

	forEachFirstVersion(t, theFirstVersionBuildersStoreTheStatesTheyName)
}

func theFirstVersionBuildersStoreTheStatesTheyName(t *testing.T, firstVersion firstVersionBuilder) {
	t.Helper()

	parties := backuptest.NewParties(t, 3)
	self := parties[0]
	database := pgtest.Clone(t)

	builders := []struct {
		state    vault.State
		decision artifacts.Decision
		store    func(*testing.T, *pgtest.Database, backuptest.Party, artifacts.VaultManifest)
	}{
		{vault.StateExpired, "", backuptest.StoreExpired},
		{vault.StateInvited, "", backuptest.StoreInvited},
		{vault.StateAccepted, artifacts.DecisionAccepted, backuptest.StoreAccepted},
		{vault.StateRejected, artifacts.DecisionRejected, backuptest.StoreRejected},
	}

	for _, builder := range builders {
		version := firstVersion(t, parties, backuptest.AnyTwo(parties))
		builder.store(t, database, self, version)

		row := readVault(t, database, ids.VaultID(version.VaultID))
		require.Equal(t, builder.state, row.State)
		require.Equal(t, version.Hash(), row.VaultHash)
		require.Equal(t, vault.MembershipMember, row.Membership)
		require.False(t, row.RestoredFromBackup)

		if builder.decision == "" {
			require.Nil(t, row.Acceptance, builder.state)

			continue
		}

		require.NotNil(t, row.Acceptance, builder.state)
		requireDecision(t, self, version.Hash(), builder.decision, row.Acceptance.ArtifactBytes)
	}

	requireNoAccount(t, database)
	readNodeIdentity(t, database, self.ID)
}

// The joining builder leaves the vault joining at the root of the lineage
// the newcomer was invited on, with the proposal pending and its invitation
// undecided, and no final version for the node.
func TestTheJoiningBuilderStoresAnUndecidedProposal(t *testing.T) {
	t.Parallel()

	forEachFirstVersion(t, theJoiningBuilderStoresAnUndecidedProposal)
}

func theJoiningBuilderStoresAnUndecidedProposal(t *testing.T, firstVersion firstVersionBuilder) {
	t.Helper()

	parties := backuptest.NewParties(t, 4)
	holders, newcomer := parties[:3], parties[3]
	first := firstVersion(t, holders, backuptest.AnyTwo(holders))
	entry := backuptest.Successor(t, first, holders[:2], newcomer, holders[2].ID)
	database := pgtest.Clone(t)

	backuptest.StoreJoining(t, database, newcomer, entry)

	vaultID := ids.VaultID(first.VaultID)
	handle := postgres.NewHandle(database.Pool(t, pgtest.Owner, 3))
	versions := postgres.NewVaultVersionRepo(handle)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		memory, err := versions.LoadMemory(ctx, vaultID)
		require.NoError(t, err)
		require.NotNil(t, memory.Vault)
		require.Equal(t, vault.StateJoining, memory.Vault.State)
		require.Equal(t, first.Hash(), memory.Vault.VaultHash)

		_, onChain := memory.CurrentFinal()
		require.False(t, onChain, "a joining vault has a final version for the node")

		invitation, found, err := versions.InvitationByHash(ctx, entry.Manifest.Hash())
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, vault.InvitationStatePending, invitation.State)
		require.Nil(t, invitation.Manager)

		proposal, found, err := versions.VersionByHash(ctx, entry.Manifest.Hash())
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, vault.VersionStatusPending, proposal.Status)

		return nil
	}))

	requireNoAccount(t, database)
	readNodeIdentity(t, database, newcomer.ID)
}

// A node that gave up its seat keeps its chain: the vault stays accepted at
// the same current final version, which still seats the node; the
// membership says replaced and the node is recorded as removed by the
// version that removed it.
func TestGiveUpSeatKeepsTheChainAndRecordsTheSeatGivenUp(t *testing.T) {
	t.Parallel()

	forEachFirstVersion(t, giveUpSeatKeepsTheChainAndRecordsTheSeatGivenUp)
}

func giveUpSeatKeepsTheChainAndRecordsTheSeatGivenUp(t *testing.T, firstVersion firstVersionBuilder) {
	t.Helper()

	parties := backuptest.NewParties(t, 4)
	holders, self := parties[:3], parties[0]
	version := firstVersion(t, holders, backuptest.AnyTwo(holders))
	removing := backuptest.Successor(t, version, holders[1:], parties[3], self.ID)
	database := pgtest.Clone(t)
	vaultID := ids.VaultID(version.VaultID)

	backuptest.StoreAccepted(t, database, self, version)
	backuptest.GiveUpSeat(t, database, self, removing)

	row := readVault(t, database, vaultID)
	require.Equal(t, vault.MembershipReplaced, row.Membership)
	require.Equal(t, vault.StateAccepted, row.State)

	handle := postgres.NewHandle(database.Pool(t, pgtest.Owner, 3))

	var memory vault.Memory

	require.NoError(t, postgres.NewManager(handle).DoConsistentRead(t.Context(), func(ctx context.Context) error {
		var err error

		memory, err = postgres.NewVaultVersionRepo(handle).LoadMemory(ctx, vaultID)

		return err
	}))

	current, onChain := memory.CurrentFinal()
	require.True(t, onChain)
	require.Equal(t, version.Hash(), current.VaultHash)

	_, seated := current.Manifest.SeatOf(self.ID.UUID())
	require.True(t, seated)

	require.Len(t, memory.Removed, 1)
	require.Equal(t, self.ID, memory.Removed[0].SignerID)
	require.Equal(t, removing.Manifest.Hash(), memory.Removed[0].RemovedByVaultHash)
}

// A recorded conflict leaves the chain where it is: the node's current
// final version is its own successor, it keeps its seat, the conflict pairs
// its own version with the conflicting one, and the holder both versions
// removed is recorded as removed.
func TestStoreConflictRecordsTheConflictAndKeepsTheChain(t *testing.T) {
	t.Parallel()

	forEachFirstVersion(t, storeConflictRecordsTheConflictAndKeepsTheChain)
}

func storeConflictRecordsTheConflictAndKeepsTheChain(t *testing.T, firstVersion firstVersionBuilder) {
	t.Helper()

	parties := backuptest.NewParties(t, 5)
	holders, self := parties[:3], parties[1]
	first := firstVersion(t, holders, backuptest.AnyTwo(holders))
	kept := []backuptest.Party{holders[0], holders[1]}
	own := backuptest.Successor(t, first, kept, parties[3], holders[2].ID)
	conflicting := backuptest.Successor(t, first, kept, parties[4], holders[2].ID)
	database := pgtest.Clone(t)
	vaultID := ids.VaultID(first.VaultID)

	backuptest.StoreAccepted(t, database, self, first)
	backuptest.StoreFinalSuccessor(t, database, self, own)
	backuptest.StoreConflict(t, database, self, conflicting)

	handle := postgres.NewHandle(database.Pool(t, pgtest.Owner, 3))

	var memory vault.Memory

	require.NoError(t, postgres.NewManager(handle).DoConsistentRead(t.Context(), func(ctx context.Context) error {
		var err error

		memory, err = postgres.NewVaultVersionRepo(handle).LoadMemory(ctx, vaultID)

		return err
	}))

	current, onChain := memory.CurrentFinal()
	require.True(t, onChain)
	require.Equal(t, own.Manifest.Hash(), current.VaultHash)
	require.Equal(t, vault.MembershipMember, memory.Vault.Membership)
	require.Len(t, memory.Conflicts, 1)
	require.Equal(t, own.Manifest.Hash(), memory.Conflicts[0].OwnVaultHash)
	require.Equal(t, conflicting.Manifest.Hash(), memory.Conflicts[0].ConflictingVaultHash)
	require.True(t, memory.IsRemoved(holders[2].ID))
}

func readVault(t *testing.T, database *pgtest.Database, vaultID ids.VaultID) *vault.Vault {
	t.Helper()

	repo := postgres.NewVaultRepo(postgres.NewHandle(database.Pool(t, pgtest.Owner, 3)))

	row, found, err := repo.GetByVaultID(t.Context(), vaultID)
	require.NoError(t, err)
	require.True(t, found)

	return row
}

// requireDecision checks that stored is the node's signed decision on the
// version, verifying under its identity key.
func requireDecision(
	t *testing.T, self backuptest.Party, vaultHash string, decision artifacts.Decision, stored []byte,
) {
	t.Helper()

	signed, err := artifact.Decode(stored)
	require.NoError(t, err)

	decoded, err := artifacts.DecodeVaultAcceptance(signed.Canonical)
	require.NoError(t, err)

	decoded.IdentitySignature = signed.IdentitySignature
	require.NoError(t, decoded.Verify(self.Identity.IdentityPublicKey))
	require.Equal(t, vaultHash, decoded.VaultHash)
	require.Equal(t, self.ID.UUID(), decoded.SignerID)
	require.Equal(t, decision, decoded.Decision)
}

func requireNoAccount(t *testing.T, database *pgtest.Database) {
	t.Helper()

	var accounts int

	require.NoError(t, database.Owner.QueryRow(t.Context(), "SELECT count(*) FROM accounts").Scan(&accounts))
	require.Zero(t, accounts)
}

func readNodeIdentity(t *testing.T, database *pgtest.Database, self ids.SignerID) {
	t.Helper()

	repo := postgres.NewIdentityRepo(postgres.NewHandle(database.Pool(t, pgtest.Owner, 3)))

	identity, found, err := repo.Get(t.Context())
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, self, identity.SignerID)
}

// firstVersionBuilder makes a vault's first version for the parties under
// the rule.
type firstVersionBuilder func(pgtest.Setup, []backuptest.Party, accessrule.Rule) artifacts.VaultManifest

// forEachFirstVersion runs check once for a first version of either
// layout: one of the first layout and a created one that names seats.
func forEachFirstVersion(t *testing.T, check func(*testing.T, firstVersionBuilder)) {
	t.Helper()

	for name, build := range map[string]firstVersionBuilder{
		"a first-layout first version":     backuptest.FirstVersion,
		"a first version that names seats": backuptest.FirstVersionV2,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			check(t, build)
		})
	}
}
