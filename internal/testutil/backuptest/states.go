package backuptest

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// expirySweepBatch is the batch StoreExpired's sweep runs with, as one pass
// of the product's expiry sweep does; the sweep must retire one vault of it.
const expirySweepBatch = 1024

// The builders below store a vault's first version as an invitation, decided
// or not, or expired, and a proposal a newcomer was invited to, undecided.
// Each writes the units the product writes, in the product's order, through
// its repositories as the database's owner; like StoreNode they append no
// audit event, and they store no account.

// StoreInvited writes into database self's identity and version -- the first
// version of a vault self is a participant of -- as the node stores an
// announced vault: an undecided invitation, state invited.
func StoreInvited(t *testing.T, database *pgtest.Database, self Party, version artifacts.VaultManifest) {
	t.Helper()

	storeAnnounced(t, database, self, version)
}

// StoreAccepted is StoreInvited followed by its managers' acceptance, signed
// by self's API custodian and stored on the row in a unit of its own: state
// accepted, the vault's first version the node's current final one, and no
// account made on it.
func StoreAccepted(t *testing.T, database *pgtest.Database, self Party, version artifacts.VaultManifest) {
	t.Helper()

	storeAnnounced(t, database, self, version)
	storeManagersDecision(t, database, self, version, artifacts.DecisionAccepted)
}

// StoreRejected is StoreInvited followed by its managers' rejection, signed
// by self's API custodian: state rejected.
func StoreRejected(t *testing.T, database *pgtest.Database, self Party, version artifacts.VaultManifest) {
	t.Helper()

	storeAnnounced(t, database, self, version)
	storeManagersDecision(t, database, self, version, artifacts.DecisionRejected)
}

// StoreExpired is StoreInvited followed by the product's expiry sweep run at
// the instant version's window closes: state expired, with no decision. The
// sweep must retire this vault alone: database holding another undecided
// invitation whose window closed by then fails the test, and nothing is
// expired.
func StoreExpired(t *testing.T, database *pgtest.Database, self Party, version artifacts.VaultManifest) {
	t.Helper()

	storeAnnounced(t, database, self, version)

	closes := time.UnixMilli(version.ExpiresAtUnixMs).UTC()
	handle := postgres.NewHandle(database.Pool(t))

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		retired, err := postgres.NewVaultRepo(handle).ExpireSweep(ctx, closes, expirySweepBatch)
		require.NoError(t, err)
		require.Equal(t, int64(1), retired,
			"the sweep retired %d invitations, not the vault's alone", retired)

		return nil
	}))
}

// StoreJoining writes into database what self, a newcomer of entry (a
// Successor it was invited to), stores of the proposal before its managers
// decide: its identity, the vault joining at the root of the lineage it was
// invited on, the lineage's later entries for the proposal, and the proposal
// pending with its invitation, undecided. The vault has no final version for
// the node.
func StoreJoining(t *testing.T, database *pgtest.Database, self Party, entry artifacts.LineageEntry) {
	t.Helper()

	lineage, err := newcomerLineage(self, entry)
	require.NoError(t, err)

	instant := now()
	handle := postgres.NewHandle(database.Pool(t))

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		storeIdentity(ctx, t, handle, self)
		propose(ctx, t, handle, lineage, entry, instant)

		return nil
	}))
}

// storeAnnounced stores self's identity and version invited, in one unit.
func storeAnnounced(t *testing.T, database *pgtest.Database, self Party, version artifacts.VaultManifest) {
	t.Helper()

	require.True(t, seated(version, self.ID), "party %s is no participant of the version", self.ID)

	instant := now()
	handle := postgres.NewHandle(database.Pool(t))

	row, err := vault.NewVault(vault.Params{
		VaultID: ids.VaultID(version.VaultID), Manifest: version,
		ExpiresAt: time.UnixMilli(version.ExpiresAtUnixMs).UTC(),
	}, instant)
	require.NoError(t, err)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		storeIdentity(ctx, t, handle, self)

		inserted, insertErr := postgres.NewVaultRepo(handle).Insert(ctx, row)
		require.NoError(t, insertErr)
		require.True(t, inserted, "the database already holds the vault")

		return nil
	}))
}

// storeManagersDecision stores the managers' decision on the invited first
// version, signed by self's API custodian, in a unit that locks the row
// first.
func storeManagersDecision(
	t *testing.T, database *pgtest.Database, self Party, version artifacts.VaultManifest, decision artifacts.Decision,
) {
	t.Helper()

	instant := now()
	handle := postgres.NewHandle(database.Pool(t))
	vaults := postgres.NewVaultRepo(handle)

	signedDecision := vaultDecision(t, self, version.Hash(), decision, instant.UnixMilli()).Acceptance
	signed := artifact.Signed{
		Canonical: signedDecision.Canonical(), IdentitySignature: signedDecision.IdentitySignature,
	}.Encode()
	stored := &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: signed, ArtifactHash: artifact.Hash(signed),
		DecidedAt: instant,
	}

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		row, found, err := vaults.GetLockByVaultID(ctx, ids.VaultID(version.VaultID))
		require.NoError(t, err)
		require.True(t, found)

		if decision == artifacts.DecisionAccepted {
			require.NoError(t, row.Accept(stored, instant))
		} else {
			require.NoError(t, row.Reject(stored, instant))
		}

		affected, err := vaults.UpdateDecision(ctx, row)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)

		return nil
	}))
}

// GiveUpSeat records in database that self gave up its seat in the vault,
// as the node does when a conflicting final version it records removes it:
// in one unit, the vault row locked first, membership replaced at the
// instant it runs. The node's chain does not move, so its current final
// version still seats it. The vault must be one self holds in database
// (StoreNode or StoreFinalSuccessor) and still be a member of.
func GiveUpSeat(t *testing.T, database *pgtest.Database, self Party, vaultID ids.VaultID) {
	t.Helper()

	instant := now()
	handle := postgres.NewHandle(database.Pool(t))
	vaults := postgres.NewVaultRepo(handle)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		row, found, err := vaults.GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)
		require.True(t, found, "party %s holds no row of the vault", self.ID)
		require.Equal(t, vault.MembershipMember, row.Membership, "party %s gave up its seat already", self.ID)

		affected, err := vaults.SetMembership(ctx, vaultID, vault.MembershipReplaced, instant)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected)

		return nil
	}))
}
