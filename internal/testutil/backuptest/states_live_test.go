package backuptest_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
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

	parties := backuptest.NewParties(t, 3)
	self := parties[0]
	database := pgtest.New(t, migrations())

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
		version := backuptest.FirstVersion(t, parties, backuptest.AnyTwo(parties))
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

	parties := backuptest.NewParties(t, 4)
	holders, newcomer := parties[:3], parties[3]
	first := backuptest.FirstVersion(t, holders, backuptest.AnyTwo(holders))
	entry := backuptest.Successor(t, first, holders[:2], newcomer, holders[2].ID)
	database := pgtest.New(t, migrations())

	backuptest.StoreJoining(t, database, newcomer, entry)

	vaultID := ids.VaultID(first.VaultID)
	handle := postgres.NewHandle(database.Pool(t))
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

func readVault(t *testing.T, database *pgtest.Database, vaultID ids.VaultID) *vault.Vault {
	t.Helper()

	row, found, err := postgres.NewVaultRepo(postgres.NewHandle(database.Pool(t))).GetByVaultID(t.Context(), vaultID)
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

	identity, found, err := postgres.NewIdentityRepo(postgres.NewHandle(database.Pool(t))).Get(t.Context())
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, self, identity.SignerID)
}
