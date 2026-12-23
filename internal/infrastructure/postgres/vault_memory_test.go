package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

func (s *versionStore) vaultPresent(t *testing.T, vaultID ids.VaultID) bool {
	t.Helper()

	_, found, err := s.vaults.GetByVaultID(t.Context(), vaultID)
	require.NoError(t, err)

	return found
}

func (s *versionStore) holdLineage(t *testing.T, vaultID ids.VaultID, heldAt time.Time) []artifacts.LineageEntry {
	t.Helper()

	root := repositoryTestVaultManifest(vaultID.UUID())
	entries := []artifacts.LineageEntry{
		{Manifest: root, Acceptances: nil},
		lineageEntry(vaultID, 1, root.Hash(), heldAt),
	}

	require.NoError(t, s.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		return s.versions.HoldLineage(ctx, vaultID, entries, heldAt)
	}))

	return entries
}

func (s *versionStore) heldLineage(t *testing.T, vaultID ids.VaultID) bool {
	t.Helper()

	_, found, err := s.versions.HeldLineage(t.Context(), vaultID)
	require.NoError(t, err)

	return found
}

func (s *versionStore) roomForJoining(t *testing.T) bool {
	t.Helper()

	var room bool

	require.NoError(t, s.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		var err error
		room, err = s.vaults.MakeRoomForJoining(ctx)

		return err
	}))

	return room
}

// Sixteen joining vaults with no decision of either kind are kept. Making
// room for a seventeenth deletes the oldest of them whole: its proposal, the
// proposal's invitation and the lineage held for it. A joining vault with a
// manager decision, or with a proposal the node rejected, is older still and
// neither counted nor chosen.
func TestUndecidedJoiningVaultsAreBounded(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t)
	minute := func(minutes int) time.Time { return store.now.Add(time.Duration(minutes) * time.Minute) }

	decided := store.joiningVault(t, minute(-10))
	decidedProposal := store.newcomerProposal(t, decided, nil, minute(-10))
	store.managerDecides(t, decidedProposal, vault.InvitationStateRejected)

	rejecting := store.joiningVault(t, minute(-9))
	rejected := store.newcomerProposal(t, rejecting, nil, minute(-9))
	store.nodeRejects(t, rejected, minute(-9))

	undecided := make([]*vault.Vault, 0, vault.MaxUndecidedJoining)
	proposals := make([]stored, 0, vault.MaxUndecidedJoining)

	for index := range vault.MaxUndecidedJoining {
		require.True(t, store.roomForJoining(t), "room while fewer than the bound exist")

		joining := store.joiningVault(t, minute(index))
		undecided = append(undecided, joining)
		proposals = append(proposals, store.newcomerProposal(t, joining, nil, minute(index)))
	}

	store.holdLineage(t, undecided[0].VaultID, minute(0))

	require.True(t, store.roomForJoining(t))

	require.False(t, store.vaultPresent(t, undecided[0].VaultID), "the oldest undecided vault is deleted")
	store.requireGone(t, proposals[0])
	require.False(t, store.heldLineage(t, undecided[0].VaultID), "its held lineage goes with it")

	for index := 1; index < len(undecided); index++ {
		require.True(t, store.vaultPresent(t, undecided[index].VaultID))
		store.requireKept(t, proposals[index])
	}

	require.True(t, store.vaultPresent(t, decided.VaultID))
	require.True(t, store.vaultPresent(t, rejecting.VaultID))
	store.requireKept(t, decidedProposal, rejected)

	require.True(t, store.roomForJoining(t), "fifteen undecided: room without eviction")
	require.True(t, store.vaultPresent(t, undecided[1].VaultID))
}

func (s *versionStore) roomForNewcomerRejection(t *testing.T, rejecting ids.VaultID, now time.Time) bool {
	t.Helper()

	var room bool

	s.asWorker(t, rejecting, func(ctx context.Context) error {
		var err error
		room, err = s.versions.MakeRoomForNewcomerRejection(ctx, rejecting, now)

		return err
	})

	return room
}

// rejectedNewcomer stores a joining node's proposal on lineage and the
// node's own rejection of it, with the given deadline and rejection instant.
func (s *versionStore) rejectedNewcomer(
	t *testing.T,
	joining *vault.Vault,
	lineage []artifacts.LineageEntry,
	receivedAt, deadline, rejectedAt time.Time,
) stored {
	t.Helper()

	row := s.newcomerProposal(t, joining, lineage, receivedAt)

	// The deadline is set apart from the manifest's window, which the
	// fixture derives from the receipt.
	_, err := s.owner.Exec(t.Context(), `UPDATE vault_versions SET expires_at = $2 WHERE vault_hash = $1`,
		row.version.VaultHash, deadline)
	require.NoError(t, err)
	s.nodeRejects(t, row, rejectedAt)

	return row
}

// Sixteen node-rejected proposals spread over four joining vaults fill the
// node-wide budget, one slot per proposal. A seventeenth slot needs an
// evictable rejection in another vault than the one being rejected; a vault
// left without a proposal is deleted whole. Proposals in a joining vault its
// managers decided on are not counted.
func TestNewcomerRejectionsAreCountedPerProposal(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t)
	old := store.now.Add(-72 * time.Hour)
	minute := func(minutes int) time.Time { return store.now.Add(time.Duration(minutes) * time.Minute) }

	// The oldest vault holds one rejected proposal, past its margin, on a
	// lineage entry of its own, and a held lineage.
	lone := store.joiningVault(t, old)
	entry := lineageEntry(lone.VaultID, 1, lone.VaultHash, old)
	loneProposal := store.rejectedNewcomer(t, lone, []artifacts.LineageEntry{entry}, old,
		old, store.now.Add(-vault.OwnRejectionRetention))
	store.holdLineage(t, lone.VaultID, old)

	// Three vaults with five fresh rejections each: sixteen in all.
	crowded := make([]stored, 0, 15)
	vaults := make([]*vault.Vault, 0, 3)

	for vaultIndex := range 3 {
		joining := store.joiningVault(t, minute(vaultIndex*10))
		vaults = append(vaults, joining)

		for index := range 5 {
			received := minute(vaultIndex*10 + index)
			crowded = append(crowded, store.rejectedNewcomer(t, joining, nil, received, received, received))
		}
	}

	// A vault whose managers decided, with rejections of its own, past their
	// margin: not counted, never chosen.
	decided := store.joiningVault(t, old)
	decidedProposal := store.newcomerProposal(t, decided, nil, old)
	store.managerDecides(t, decidedProposal, vault.InvitationStateAccepted)
	decidedRejections := []stored{
		store.rejectedNewcomer(t, decided, nil, old, old, old),
		store.rejectedNewcomer(t, decided, nil, old, old, old),
	}

	newcomer := store.joiningVault(t, minute(60))
	store.newcomerProposal(t, newcomer, nil, minute(60))

	require.False(t, store.roomForNewcomerRejection(t, lone.VaultID, store.now),
		"the only evictable rejection is in the vault being rejected")
	store.requireKept(t, loneProposal)

	require.False(t, store.roomForNewcomerRejection(t, newcomer.VaultID, store.now.Add(-time.Second)),
		"one second inside the margin")
	store.requireKept(t, loneProposal)

	require.True(t, store.roomForNewcomerRejection(t, newcomer.VaultID, store.now))
	store.requireGone(t, loneProposal)
	require.False(t, store.vaultPresent(t, lone.VaultID), "a vault left without a proposal is deleted whole")
	require.False(t, store.heldLineage(t, lone.VaultID))
	require.False(t, store.present(t, entry.Manifest.Hash()), "its lineage entries go with it")

	store.requireKept(t, crowded...)
	store.requireKept(t, decidedRejections...)
	store.requireKept(t, decidedProposal)

	for _, joining := range vaults {
		require.True(t, store.vaultPresent(t, joining.VaultID))
	}

	// Fifteen now: a second proposal in an existing vault takes its own slot.
	store.rejectedNewcomer(t, vaults[0], nil, minute(100), minute(100), minute(100))
	require.False(t, store.roomForNewcomerRejection(t, newcomer.VaultID, store.now),
		"sixteen again, none past its margin")
	store.requireKept(t, crowded...)
}

// The held lineages keep the sixteen received last, one per vault: holding a
// seventeenth evicts the oldest, holding again for a vault replaces its
// lineage, and the lineage just held is kept even when older than the rest.
func TestHeldLineagesKeepSixteen(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t)
	vaultIDs := make([]ids.VaultID, 0, vault.MaxHeldLineages+1)

	for index := range vault.MaxHeldLineages + 1 {
		vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
		vaultIDs = append(vaultIDs, vaultID)
		held := store.holdLineage(t, vaultID, store.now.Add(time.Duration(index)*time.Minute))

		entries, found, err := store.versions.HeldLineage(t.Context(), vaultID)
		require.NoError(t, err)
		require.True(t, found)
		require.Len(t, entries, len(held))

		for position := range held {
			require.Equal(t, held[position].Canonical(), entries[position].Canonical())
		}
	}

	countHeld := func() int { return store.countRows(t, `SELECT count(*) FROM vault_pending_lineages`) }

	require.Equal(t, vault.MaxHeldLineages, countHeld())
	require.False(t, store.heldLineage(t, vaultIDs[0]), "the oldest is evicted")
	require.True(t, store.heldLineage(t, vaultIDs[1]))

	store.holdLineage(t, vaultIDs[1], store.now.Add(time.Hour))
	require.Equal(t, vault.MaxHeldLineages, countHeld(), "holding again replaces, it does not add")
	require.True(t, store.heldLineage(t, vaultIDs[2]))

	late := ids.VaultID(uuid.Must(uuid.NewV7()))
	store.holdLineage(t, late, store.now.Add(-time.Hour))
	require.Equal(t, vault.MaxHeldLineages, countHeld())
	require.True(t, store.heldLineage(t, late), "the lineage just held is kept")
	require.False(t, store.heldLineage(t, vaultIDs[2]), "the oldest of the others goes")

	require.NoError(t, store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		dropped, err := store.versions.DropHeldLineage(ctx, late)
		require.Equal(t, int64(1), dropped)

		return err
	}))
	require.False(t, store.heldLineage(t, late))
}

// A vault records at most eight conflicts, each pair once.
func TestConflictCapIsEight(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t)
	parent := store.acceptedVault(t)
	own := lineageEntry(parent.VaultID, 1, parent.VaultHash, store.now)

	conflict := func() vault.Conflict {
		other := lineageEntry(parent.VaultID, 1, parent.VaultHash, store.now)

		return vault.Conflict{
			OwnVaultHash: own.Manifest.Hash(), ConflictingVaultHash: other.Manifest.Hash(),
			Own: own, Conflicting: other, RecordedAt: store.now,
		}
	}

	insert := func(c vault.Conflict) bool {
		var recorded bool

		store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
			var err error
			recorded, err = store.versions.InsertConflict(ctx, parent.VaultID, c)

			return err
		})

		return recorded
	}

	first := conflict()
	require.True(t, insert(first))
	require.False(t, insert(first), "a pair is recorded once")

	for range vault.MaxConflictsPerVault - 1 {
		require.True(t, insert(conflict()))
	}

	require.False(t, insert(conflict()), "the ninth is not recorded")

	other := store.acceptedVault(t)
	otherOwn := lineageEntry(other.VaultID, 1, other.VaultHash, store.now)
	otherConflicting := lineageEntry(other.VaultID, 1, other.VaultHash, store.now)
	store.asWorker(t, other.VaultID, func(ctx context.Context) error {
		recorded, err := store.versions.InsertConflict(ctx, other.VaultID, vault.Conflict{
			OwnVaultHash: otherOwn.Manifest.Hash(), ConflictingVaultHash: otherConflicting.Manifest.Hash(),
			Own: otherOwn, Conflicting: otherConflicting, RecordedAt: store.now,
		})
		require.True(t, recorded, "another vault has a cap of its own")

		return err
	})

	conflicts, err := store.versions.Conflicts(t.Context())
	require.NoError(t, err)
	require.Len(t, conflicts, vault.MaxConflictsPerVault+1)

	store.read(t, func(ctx context.Context) error {
		memory, loadErr := store.apiVersions.LoadMemory(ctx, parent.VaultID)
		require.NoError(t, loadErr)
		require.Len(t, memory.Conflicts, vault.MaxConflictsPerVault)
		require.Equal(t, own.Canonical(), memory.Conflicts[0].Own.Canonical())

		return nil
	})
}

// What the node remembers about a vault reads back through its memory: known
// participants from the chain (signer process) and from an accepted proposal
// (API), removed participants, removal records and acceptances known only by
// hash, each written by the role that writes it in production.
func TestTheVaultMemoryReadsBackWhatEachRoleRecorded(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t)
	parent := store.acceptedVault(t)
	offer := store.proposal(t, parent.VaultID, parent.VaultHash, 1, vault.VersionStatusRemovalOffer, store.now)
	participant := offer.version.Manifest.Participants[0]

	chainKnown := vault.KnownParticipant{
		SignerID: ids.SignerID(participant.SignerID), IdentityFingerprint: participant.IdentityKeyFingerprint,
		EncryptionFingerprint: participant.EncryptionKeyFingerprint, Seat: participant.Seat,
		Origin: vault.KnownOriginChain, SourceVaultHash: parent.VaultHash,
	}
	acceptedKnown := chainKnown
	acceptedKnown.Origin = vault.KnownOriginAcceptedProposal
	acceptedKnown.SourceVaultHash = offer.version.VaultHash
	acceptedKnown.PreviousVaultHash = parent.VaultHash
	removed := vault.RemovedParticipant{
		SignerID: chainKnown.SignerID, IdentityFingerprint: chainKnown.IdentityFingerprint,
		EncryptionFingerprint: chainKnown.EncryptionFingerprint, RemovedByVaultHash: offer.version.VaultHash,
	}
	unknown := hashOf("a version known only by hash")
	record := vault.RemovalRecord{
		PreviousVaultHash: parent.VaultHash, RemovingVaultHash: offer.version.VaultHash, RecordedAt: store.now,
	}

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		known := []vault.KnownParticipant{chainKnown}
		require.NoError(t, store.versions.AddKnown(ctx, parent.VaultID, known, store.now))
		require.NoError(t, store.versions.AddKnown(ctx, parent.VaultID, known, store.now),
			"a participant known from the same version is recorded once")
		require.NoError(t, store.versions.AddRemoved(ctx, parent.VaultID,
			[]vault.RemovedParticipant{removed}, store.now))

		return store.versions.InsertHashOnly(ctx, parent.VaultID,
			vault.HashOnly{VaultHash: unknown, Sequence: null.Null[uint64]{}}, []byte("own acceptance"), store.now)
	})

	store.asAPI(t, parent.VaultID, func(ctx context.Context) error {
		require.NoError(t, store.apiVersions.AddKnown(ctx, parent.VaultID,
			[]vault.KnownParticipant{acceptedKnown}, store.now))

		recorded, err := store.apiVersions.InsertRemovalRecord(ctx, parent.VaultID, record)
		require.True(t, recorded)
		require.NoError(t, err)

		recorded, err = store.apiVersions.InsertRemovalRecord(ctx, parent.VaultID, record)
		require.False(t, recorded, "one record per previous version")

		return err
	})

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		filled, err := store.versions.SetHashOnlySequence(ctx, unknown, 2)
		require.Equal(t, int64(1), filled)
		require.NoError(t, err)

		filled, err = store.versions.SetHashOnlySequence(ctx, unknown, 3)
		require.Equal(t, int64(0), filled, "the depth is filled once")

		return err
	})

	store.read(t, func(ctx context.Context) error {
		memory, err := store.apiVersions.LoadMemory(ctx, parent.VaultID)
		require.NoError(t, err)
		require.ElementsMatch(t, []vault.KnownParticipant{chainKnown, acceptedKnown}, memory.Known)
		require.Equal(t, []vault.RemovedParticipant{removed}, memory.Removed)
		require.True(t, memory.IsRemoved(chainKnown.SignerID))
		require.Equal(t, []vault.RemovalRecord{record}, memory.Removals)
		require.Equal(t, []vault.HashOnly{{VaultHash: unknown, Sequence: null.From(uint64(2))}}, memory.HashOnly)

		return nil
	})

	removalOffers, err := store.apiVersions.RemovalOffers(t.Context(), parent.VaultID)
	require.NoError(t, err)
	require.Len(t, removalOffers, 1)
	require.Equal(t, offer.version.VaultHash, removalOffers[0].VaultHash)

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		kept, deleteErr := store.versions.DeleteHashOnlyAtDepth(ctx, parent.VaultID, 2, unknown)
		require.Equal(t, int64(0), kept, "the one named is kept")
		require.NoError(t, deleteErr)

		deleted, deleteErr := store.versions.DeleteHashOnly(ctx, parent.VaultID, unknown)
		require.Equal(t, int64(1), deleted)
		require.NoError(t, deleteErr)

		deleted, deleteErr = store.versions.DeleteRemovalRecord(ctx, parent.VaultID, offer.version.VaultHash)
		require.Equal(t, int64(1), deleted)

		return deleteErr
	})
}
