package backuptest

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// errRole is the leaf of every refusal of a node state the product never
// builds.
var errRole = errors.New("the fixture refuses a node state the product does not build")

// StoreFinalSuccessor stores entry as self's final version of its vault, as
// the node stores a version every participant accepted. What it writes
// depends on self's role, and a role the product would refuse fails the test:
//
//   - a seated holder of the node's current final version (stored with
//     StoreNode or an earlier StoreFinalSuccessor) moves its chain onto entry;
//     if entry gives its seat to another, it also gives up its seat
//     (membership replaced), as the product does. A node that gave up its
//     seat takes no later version;
//   - a newcomer, seated in entry and in no earlier version, holding nothing
//     of the vault in db, joins it: its identity, the vault joining at its
//     first version, the lineage Successor invited it on, the proposal
//     accepted by its managers, then the whole lineage final and the vault
//     joined at entry's depth. The lineage is checked as the product checks
//     it before anything becomes final.
//
// Each step's participants are recorded as known from the chain and the
// holders it removed as removed.
func StoreFinalSuccessor(t *testing.T, db *pgtest.Database, self Party, entry artifacts.LineageEntry) {
	t.Helper()

	instant := now()
	pool := db.Pool(t, pgtest.Owner, storeConnections)
	defer pool.Close()

	handle := postgres.NewHandle(pool)
	vaultID := ids.VaultID(entry.Manifest.VaultID)

	require.NoError(t, postgres.NewManager(handle).Do(t.Context(), func(ctx context.Context) error {
		storeIdentity(ctx, t, handle, self)

		row, held, err := postgres.NewVaultRepo(handle).GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)

		if held {
			current, onChain, currentErr := postgres.NewVaultVersionRepo(handle).CurrentFinal(ctx, vaultID)
			require.NoError(t, currentErr)
			require.True(t, onChain, "the node's chain of the vault reaches no final version")
			require.NoError(t, checkHolder(self.ID, row, current, entry))

			advance(ctx, t, handle, self, row, current.Manifest, entry, instant)

			return nil
		}

		lineage, roleErr := newcomerLineage(self, entry)
		require.NoError(t, roleErr)

		join(ctx, t, handle, self, lineage, entry, instant)

		return nil
	}))
}

// checkHolder refuses a node holding the vault that the product would not
// move onto entry: one that gave up its seat, one whose current final
// version entry does not follow, and one that is not a holder of it.
func checkHolder(self ids.SignerID, row *vault.Vault, current vault.Version, entry artifacts.LineageEntry) error {
	switch {
	case row.Membership == vault.MembershipReplaced:
		return werr.Wrapf(errRole, "party %s gave up its seat in the vault and takes no later version", self)
	case current.VaultHash != entry.Manifest.PreviousVaultHash:
		return werr.Wrapf(errRole, "the version does not follow party %s's current final version", self)
	case !seated(current.Manifest, self):
		return werr.Wrapf(errRole, "party %s holds no seat in its current final version", self)
	default:
		return nil
	}
}

// newcomerLineage is the lineage self was invited to entry on, once self is
// shown to be a newcomer of entry: seated in it, in no version of the
// lineage, and the lineage leads to it as the product requires.
func newcomerLineage(self Party, entry artifacts.LineageEntry) ([]artifacts.LineageEntry, error) {
	if !seated(entry.Manifest, self.ID) {
		return nil, werr.Wrapf(errRole, "party %s holds no seat in the version and holds no node of the vault", self.ID)
	}

	lineage, invited := self.lineages.invitation(entry.Manifest.Hash())
	if !invited {
		return nil, werr.Wrapf(errRole,
			"party %s holds no node of the vault and is no newcomer of the version: store its node first", self.ID)
	}

	for _, earlier := range lineage {
		if seated(earlier.Manifest, self.ID) {
			return nil, werr.Wrapf(errRole, "party %s is a participant of an earlier version of the vault", self.ID)
		}
	}

	err := vault.CheckNewcomerLineage(lineage, entry.Manifest)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errRole, err), "the lineage party %s was invited on", self.ID)
	}

	err = artifacts.VerifyLineage(append(slices.Clone(lineage), entry))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errRole, err), "the version does not continue its lineage")
	}

	return lineage, nil
}

func seated(version artifacts.VaultManifest, self ids.SignerID) bool {
	_, ok := version.SeatOf(self.UUID())

	return ok
}

// advance stores entry final, moves the node's chain onto it, records the
// step's participants, and gives up the node's seat when entry removes it.
func advance(
	ctx context.Context,
	t *testing.T,
	handle postgres.Handle,
	self Party,
	row *vault.Vault,
	previous artifacts.VaultManifest,
	entry artifacts.LineageEntry,
	instant time.Time,
) {
	t.Helper()

	versions := postgres.NewVaultVersionRepo(handle)
	vaults := postgres.NewVaultRepo(handle)

	require.NoError(t, versions.InsertVersion(ctx, versionOf(entry, vault.VersionStatusFinal, instant)))

	affected, err := vaults.AdvanceFinal(ctx, row.VaultID, entry.Manifest.Sequence, instant)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected, "the node's chain did not move onto the version")

	removed := recordSteps(ctx, t, versions, row.VaultID, nil, []step{{previous: previous, entry: entry}}, instant)

	if slices.ContainsFunc(removed, func(gone vault.RemovedParticipant) bool { return gone.SignerID == self.ID }) {
		affected, err = vaults.SetMembership(ctx, row.VaultID, vault.MembershipReplaced, instant)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected, "the node did not give up its seat")
	}
}

// join stores the vault as a newcomer joins it, in the product's order: the
// row joining at the root, the lineage's later entries stored for the
// proposal, the proposal pending with its invitation, the managers'
// acceptance and the participants it makes known, then the proposal final,
// the row joined at its depth, every lineage entry final, and the
// participants and removed holders of every step.
func join(
	ctx context.Context,
	t *testing.T,
	handle postgres.Handle,
	self Party,
	lineage []artifacts.LineageEntry,
	entry artifacts.LineageEntry,
	instant time.Time,
) {
	t.Helper()

	root := lineage[0].Manifest
	hash := entry.Manifest.Hash()
	vaultID := ids.VaultID(root.VaultID)
	vaults := postgres.NewVaultRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)

	invitation := propose(ctx, t, handle, lineage, entry, instant)

	acceptManagers(ctx, t, versions, self, invitation, entry, instant)

	// The product makes the proposal final from what it stored: the lineage
	// it reads back must be the one the newcomer was invited on.
	memory, err := versions.LoadMemory(ctx, vaultID)
	require.NoError(t, err)

	stored, found := memory.NewcomerLineage(hash)
	require.True(t, found, "the node holds no lineage leading to the proposal")
	require.NoError(t, vault.CheckNewcomerLineage(stored, entry.Manifest))
	require.NoError(t, artifacts.VerifyLineage(append(slices.Clone(stored), entry)))

	affected, err := versions.SetVersionStatus(ctx, vaultID, hash, vault.VersionStatusFinal,
		null.Null[vault.WithdrawalCause]{}, &entry, instant)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	affected, err = vaults.JoinChain(ctx, vaultID, entry.Manifest.Sequence, instant)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected, "the vault did not join the node's chain")

	steps := make([]step, 0, len(stored))

	for index := 1; index < len(stored); index++ {
		earlier := stored[index]

		affected, err = versions.SetVersionStatus(ctx, vaultID, earlier.Manifest.Hash(), vault.VersionStatusFinal,
			null.Null[vault.WithdrawalCause]{}, &earlier, instant)
		require.NoError(t, err)
		require.Equal(t, int64(1), affected, "a lineage entry did not become final")

		steps = append(steps, step{previous: stored[index-1].Manifest, entry: earlier})
	}

	_, err = versions.PruneProvisional(ctx, vaultID)
	require.NoError(t, err)

	steps = append(steps, step{previous: stored[len(stored)-1].Manifest, entry: entry})
	recordSteps(ctx, t, versions, vaultID, &root, steps, instant)
}

// propose stores what a newcomer stores of a proposal on receiving it: the
// row joining at the lineage's root, the lineage's later entries for the
// proposal, and the proposal pending with its invitation, undecided. It
// returns the invitation.
func propose(
	ctx context.Context,
	t *testing.T,
	handle postgres.Handle,
	lineage []artifacts.LineageEntry,
	entry artifacts.LineageEntry,
	instant time.Time,
) vault.Invitation {
	t.Helper()

	root := lineage[0].Manifest
	hash := entry.Manifest.Hash()
	vaultID := ids.VaultID(root.VaultID)
	vaults := postgres.NewVaultRepo(handle)
	versions := postgres.NewVaultVersionRepo(handle)

	room, err := vaults.MakeRoomForJoining(ctx)
	require.NoError(t, err)
	require.True(t, room)

	inserted, err := vaults.InsertJoining(ctx, vault.NewJoining(lineage[0], instant))
	require.NoError(t, err)
	require.True(t, inserted)

	require.NoError(t, versions.UpsertProvisional(ctx, vaultID, lineage[1:], hash, instant))
	require.NoError(t, versions.InsertVersion(ctx, versionOf(entry, vault.VersionStatusPending, instant)))

	invitation := vault.Invitation{
		InvitationID: ids.NewInvitationID(), VaultID: vaultID, VaultHash: hash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		Manager: nil, NodeRejection: nil, Revocation: nil,
		ExpiredAt: null.Null[time.Time]{}, ExpiryNotice: nil,
		ExpiresAt:  time.UnixMilli(entry.Manifest.ExpiresAtUnixMs).UTC(),
		ReceivedAt: instant, CreatedAt: instant, UpdatedAt: instant,
	}
	require.NoError(t, versions.InsertInvitation(ctx, invitation))

	return invitation
}

// acceptManagers records the managers' acceptance of the invitation, which
// is the newcomer's own acceptance in the entry, and the version's
// participants as known from an accepted proposal.
func acceptManagers(
	ctx context.Context,
	t *testing.T,
	versions *postgres.VaultVersionRepo,
	self Party,
	invitation vault.Invitation,
	entry artifacts.LineageEntry,
	instant time.Time,
) {
	t.Helper()

	index := slices.IndexFunc(entry.Acceptances, func(decision artifacts.SignedVaultDecision) bool {
		return decision.Acceptance.SignerID == self.ID.UUID()
	})
	require.GreaterOrEqual(t, index, 0, "party %s did not accept the version", self.ID)

	own := entry.Acceptances[index].Acceptance
	signed := artifact.Signed{Canonical: own.Canonical(), IdentitySignature: own.IdentitySignature}.Encode()

	invitation.State = vault.InvitationStateAccepted
	invitation.Manager = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: signed, ArtifactHash: artifact.Hash(signed),
		DecidedAt: time.UnixMilli(own.DecidedAtUnixMs).UTC(),
	}
	invitation.UpdatedAt = instant

	affected, err := versions.SetManagerDecision(ctx, invitation)
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	manifest := entry.Manifest
	known := make([]vault.KnownParticipant, 0, len(manifest.Participants))

	for _, participant := range manifest.Participants {
		known = append(known, vault.KnownParticipant{
			SignerID: ids.SignerID(participant.SignerID), IdentityFingerprint: participant.IdentityKeyFingerprint,
			EncryptionFingerprint: participant.EncryptionKeyFingerprint, Seat: participant.Seat,
			Origin: vault.KnownOriginAcceptedProposal, SourceVaultHash: manifest.Hash(),
			PreviousVaultHash: manifest.PreviousVaultHash,
		})
	}

	require.NoError(t, versions.AddKnown(ctx, invitation.VaultID, known, instant))
}

// step is one version becoming final after the version before it.
type step struct {
	previous artifacts.VaultManifest
	entry    artifacts.LineageEntry
}

// recordSteps records what the steps becoming final make known: the root's
// participants for a newcomer, each step's participants, and the holders
// each step removed, which it returns.
func recordSteps(
	ctx context.Context,
	t *testing.T,
	versions *postgres.VaultVersionRepo,
	vaultID ids.VaultID,
	root *artifacts.VaultManifest,
	steps []step,
	instant time.Time,
) []vault.RemovedParticipant {
	t.Helper()

	known := make([]vault.KnownParticipant, 0, len(steps)+1)
	if root != nil {
		known = append(known, knownFrom(*root)...)
	}

	removed := make([]vault.RemovedParticipant, 0, len(steps))

	for _, final := range steps {
		known = append(known, knownFrom(final.entry.Manifest)...)

		for _, holder := range vault.RemovedBy(final.previous, final.entry.Manifest) {
			removed = append(removed, vault.RemovedParticipant{
				SignerID: ids.SignerID(holder.SignerID), IdentityFingerprint: holder.IdentityKeyFingerprint,
				EncryptionFingerprint: holder.EncryptionKeyFingerprint, RemovedByVaultHash: final.entry.Manifest.Hash(),
			})
		}
	}

	require.NoError(t, versions.AddKnown(ctx, vaultID, known, instant))
	require.NoError(t, versions.AddRemoved(ctx, vaultID, removed, instant))

	return removed
}

// storeIdentity stores self's identity, which every node holds before
// anything else. A database holding another node's identity is refused: one
// database is one node.
func storeIdentity(ctx context.Context, t *testing.T, handle postgres.Handle, self Party) {
	t.Helper()

	identities := postgres.NewIdentityRepo(handle)

	stored, found, err := identities.Get(ctx)
	require.NoError(t, err)

	if found {
		require.Equal(t, self.ID, stored.SignerID, "the database holds another node: one database is one node")

		return
	}

	bundle, found, err := self.identities.Get(ctx)
	require.NoError(t, err)
	require.True(t, found)

	inserted, err := identities.Insert(ctx, bundle)
	require.NoError(t, err)
	require.True(t, inserted)
}
