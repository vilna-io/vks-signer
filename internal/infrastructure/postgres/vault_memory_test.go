package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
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

	store := newVersionStore(t, newTestDatabase(t))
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

	store := newVersionStore(t, newTestDatabase(t))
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

	store := newVersionStore(t, newTestDatabase(t))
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

	store := newVersionStore(t, newTestDatabase(t))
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

	store := newVersionStore(t, newTestDatabase(t))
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
		filled, err := store.versions.SetHashOnlySequence(ctx, parent.VaultID, unknown, 2)
		require.Equal(t, int64(1), filled)
		require.NoError(t, err)

		filled, err = store.versions.SetHashOnlySequence(ctx, parent.VaultID, unknown, 3)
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

// The removed participants a session is checked against read back under the
// signer process's role, inside a unit and without one: exactly the vault's
// own, none from another vault, and a conflict the vault recorded adds none.
func TestTheRemovedParticipantsOfAVaultReadBackForASession(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	parent := store.acceptedVault(t)
	other := store.acceptedVault(t)
	own := lineageEntry(parent.VaultID, 1, parent.VaultHash, store.now)
	conflicting := lineageEntry(parent.VaultID, 1, parent.VaultHash, store.now)

	removed := func(vaultID ids.VaultID) vault.RemovedParticipant {
		signer := uuid.Must(uuid.NewV7())

		return vault.RemovedParticipant{
			SignerID: ids.SignerID(signer), IdentityFingerprint: repositoryTestFingerprint(signer),
			EncryptionFingerprint: identity.Fingerprint(hashOf("encryption " + signer.String())),
			RemovedByVaultHash:    hashOf("the version that removed it from " + vaultID.String()),
		}
	}

	read := func(ctx context.Context, vaultID ids.VaultID) []vault.RemovedParticipant {
		participants, err := store.versions.RemovedParticipants(ctx, vaultID)
		require.NoError(t, err)

		return participants
	}

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		recorded, err := store.versions.InsertConflict(ctx, parent.VaultID, vault.Conflict{
			OwnVaultHash: own.Manifest.Hash(), ConflictingVaultHash: conflicting.Manifest.Hash(),
			Own: own, Conflicting: conflicting, RecordedAt: store.now,
		})
		require.True(t, recorded)

		return err
	})

	require.Empty(t, read(t.Context(), parent.VaultID), "a conflict alone removed a participant")

	gone := removed(parent.VaultID)
	elsewhere := removed(other.VaultID)

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		return store.versions.AddRemoved(ctx, parent.VaultID, []vault.RemovedParticipant{gone}, store.now)
	})
	store.asWorker(t, other.VaultID, func(ctx context.Context) error {
		return store.versions.AddRemoved(ctx, other.VaultID, []vault.RemovedParticipant{elsewhere}, store.now)
	})

	require.Equal(t, []vault.RemovedParticipant{gone}, read(t.Context(), parent.VaultID))

	store.asWorker(t, parent.VaultID, func(ctx context.Context) error {
		require.Equal(t, []vault.RemovedParticipant{gone}, read(ctx, parent.VaultID))

		return nil
	})
}

// Two writers of the joining bound, each making room for and inserting a
// joining vault of its own: the second waits on the bound's lock until the
// first commits, counts the first's vault and evicts for its own, so the
// bound holds after both.
func TestTwoWritersOfTheJoiningBoundKeepIt(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))

	for index := range vault.MaxUndecidedJoining - 1 {
		store.joiningVault(t, store.now.Add(time.Duration(index)*time.Minute))
	}

	write := func(handle postgres.Handle, value *vault.Vault) func(ctx context.Context) error {
		vaults := postgres.NewVaultRepo(handle)

		return func(ctx context.Context) error {
			room, err := vaults.MakeRoomForJoining(ctx)
			if err != nil || !room {
				return errors.Join(err, errNoRoom)
			}

			_, err = vaults.InsertJoining(ctx, value)

			return err
		}
	}

	second := store.secondWorker(t)
	release, first := heldUnit(t, store.worker, write(store.worker, joiningValue(store.now.Add(time.Hour))))
	waiting := unitResult(t, second, write(second, joiningValue(store.now.Add(2*time.Hour))))

	pgtest.AwaitBlockedWriters(t, store.testDB.clone, 1, 5*time.Second,
		"the second writer must wait on the joining bound's lock")
	release()

	require.NoError(t, <-first)
	require.NoError(t, <-waiting)
	require.Equal(t, vault.MaxUndecidedJoining,
		store.countRows(t, `SELECT count(*) FROM vaults WHERE state = 'joining'`))
}

var errNoRoom = errors.New("no room")

// Two writers of the newcomer-rejection bound, each rejecting a proposal in
// its own joining vault under that vault's lock: the second waits on the
// bound's lock, counts the first's rejection and evicts the one rejection
// past its margin, so the bound holds after both.
func TestTwoWritersOfTheNewcomerRejectionBoundKeepIt(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	old := store.now.Add(-72 * time.Hour)

	evictable := store.joiningVault(t, old)
	store.rejectedNewcomer(t, evictable, nil, old, old, old)

	for vaultIndex := range 2 {
		joining := store.joiningVault(t, store.now.Add(time.Duration(vaultIndex)*time.Minute))

		for range 7 {
			store.rejectedNewcomer(t, joining, nil, store.now, store.now.Add(time.Hour), store.now)
		}
	}

	// Fifteen rejections: the first writer finds room without evicting.
	rejectingA := store.joiningVault(t, store.now)
	proposalA := store.newcomerProposal(t, rejectingA, nil, store.now)
	rejectingB := store.joiningVault(t, store.now)
	proposalB := store.newcomerProposal(t, rejectingB, nil, store.now)

	write := func(handle postgres.Handle, joining *vault.Vault, proposal stored) func(ctx context.Context) error {
		versions := postgres.NewVaultVersionRepo(handle)

		return func(ctx context.Context) error {
			_, _, err := postgres.NewVaultRepo(handle).GetLockByVaultID(ctx, joining.VaultID)
			if err != nil {
				return err
			}

			room, err := versions.MakeRoomForNewcomerRejection(ctx, joining.VaultID, store.now)
			if err != nil || !room {
				return errors.Join(err, errNoRoom)
			}

			_, err = versions.SetNodeRejection(ctx, rejectionOf(proposal, store.now))

			return err
		}
	}

	second := store.secondWorker(t)
	release, first := heldUnit(t, store.worker, write(store.worker, rejectingA, proposalA))
	waiting := unitResult(t, second, write(second, rejectingB, proposalB))

	pgtest.AwaitBlockedWriters(t, store.testDB.clone, 1, 5*time.Second,
		"the second writer must wait on the newcomer-rejection bound's lock")
	release()

	require.NoError(t, <-first)
	require.NoError(t, <-waiting)
	require.Equal(t, vault.MaxRejectedNewcomerProposals, store.countRows(t, `
		SELECT count(*) FROM vault_invitations AS i JOIN vaults AS a ON a.vault_id = i.vault_id
		WHERE a.state = 'joining' AND i.node_rejected_at IS NOT NULL`))
	require.False(t, store.vaultPresent(t, evictable.VaultID), "the second writer evicted to make room")
}

// Two writers holding lineages for vaults of their own: the second waits on
// the bound's lock, sees the first's lineage and evicts the oldest, so the
// bound holds after both.
func TestTwoWritersOfTheHeldLineageBoundKeepIt(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))

	for index := range vault.MaxHeldLineages - 1 {
		store.holdLineage(t, ids.VaultID(uuid.Must(uuid.NewV7())), store.now.Add(time.Duration(index)*time.Minute))
	}

	write := func(handle postgres.Handle, heldAt time.Time) func(ctx context.Context) error {
		vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
		root := repositoryTestVaultManifest(vaultID.UUID())
		entries := []artifacts.LineageEntry{{Manifest: root, Acceptances: nil}}

		return func(ctx context.Context) error {
			return postgres.NewVaultVersionRepo(handle).HoldLineage(ctx, vaultID, entries, heldAt)
		}
	}

	second := store.secondWorker(t)
	release, first := heldUnit(t, store.worker, write(store.worker, store.now.Add(time.Hour)))
	waiting := unitResult(t, second, write(second, store.now.Add(2*time.Hour)))

	pgtest.AwaitBlockedWriters(t, store.testDB.clone, 1, 5*time.Second,
		"the second writer must wait on the held-lineage bound's lock")
	release()

	require.NoError(t, <-first)
	require.NoError(t, <-waiting)
	require.Equal(t, vault.MaxHeldLineages, store.countRows(t, `SELECT count(*) FROM vault_pending_lineages`))
}

// A proposal chosen for eviction whose vault the managers decided on before
// the choice is checked again is kept, and the next candidate goes instead.
func TestANewcomerRejectionDecidedOnceChosenIsKeptAndTheNextTried(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	old := store.now.Add(-72 * time.Hour)

	first := store.joiningVault(t, old)
	firstRejection := store.rejectedNewcomer(t, first, nil, old, old, old)
	firstPending := store.newcomerProposal(t, first, nil, store.now)

	next := store.joiningVault(t, old)
	nextRejection := store.rejectedNewcomer(t, next, nil, old.Add(time.Minute), old, old)

	// Fifteen fresh rejections: seventeen counted, sixteen once the first
	// vault's managers decided, so a slot still needs the next candidate.
	fresh := make([]stored, 0, 15)

	for vaultIndex := range 3 {
		joining := store.joiningVault(t, store.now.Add(time.Duration(vaultIndex)*time.Minute))

		for range 5 {
			fresh = append(fresh, store.rejectedNewcomer(t, joining, nil, store.now, store.now.Add(time.Hour),
				store.now))
		}
	}

	rejecting := store.joiningVault(t, store.now)
	store.newcomerProposal(t, rejecting, nil, store.now)

	var locked []ids.VaultID

	postgres.SetVictimLocked(store.versions, func(vaultID ids.VaultID) {
		locked = append(locked, vaultID)
		if len(locked) > 1 {
			return
		}

		// The managers' decision, committed before the eviction checks its
		// choice again.
		_, err := store.owner.Exec(t.Context(), `
			UPDATE vault_invitations
			SET manager_decision = 'accepted', manager_artifact_bytes = 'manager acceptance',
			    manager_artifact_hash = $2, manager_decided_at = $3, updated_at = $3
			WHERE invitation_id = $1`,
			firstPending.invitation.InvitationID.UUID(), hashOf("manager acceptance"), store.now)
		require.NoError(t, err)
	})

	require.True(t, store.roomForNewcomerRejection(t, rejecting.VaultID, store.now))
	require.Equal(t, []ids.VaultID{first.VaultID, next.VaultID}, locked, "the first choice, then the next")

	store.requireKept(t, firstRejection, firstPending)
	store.requireGone(t, nextRejection)
	require.False(t, store.vaultPresent(t, next.VaultID))
	store.requireKept(t, fresh...)
}

// A victim whose vault another transaction holds is passed over at once: the
// eviction neither waits for it nor fails, and takes the next oldest.
func TestALockedVictimVaultIsPassedOverWithoutWaiting(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	joining := make([]*vault.Vault, 0, vault.MaxUndecidedJoining)

	for index := range vault.MaxUndecidedJoining {
		joining = append(joining, store.joiningVault(t, store.now.Add(time.Duration(index)*time.Minute)))
	}

	holder := store.secondWorker(t)
	release, held := heldUnit(t, holder, func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(holder).GetLockByVaultID(ctx, joining[0].VaultID)

		return err
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var room bool

	require.NoError(t, store.workerUnit.Do(ctx, func(ctx context.Context) error {
		var err error
		room, err = store.vaults.MakeRoomForJoining(ctx)

		return err
	}), "the eviction does not wait for the held vault")
	require.True(t, room)

	release()
	require.NoError(t, <-held)

	require.True(t, store.vaultPresent(t, joining[0].VaultID), "the held vault is passed over")
	require.False(t, store.vaultPresent(t, joining[1].VaultID), "the next oldest goes instead")
}

// A held lineage or a conflict holds versions of the vault it is filed under
// only: the encoder refuses another vault's, and so does the decoder when
// storage holds one.
func TestHeldLineagesAndConflictsOfAnotherVaultAreRefused(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	parent := store.acceptedVault(t)
	other := store.acceptedVault(t)
	foreign := lineageEntry(other.VaultID, 1, other.VaultHash, store.now)
	own := lineageEntry(parent.VaultID, 1, parent.VaultHash, store.now)

	err := store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		return store.versions.HoldLineage(ctx, parent.VaultID, []artifacts.LineageEntry{foreign}, store.now)
	})
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.False(t, store.heldLineage(t, parent.VaultID))

	err = store.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := store.versions.InsertConflict(ctx, parent.VaultID, vault.Conflict{
			OwnVaultHash: own.Manifest.Hash(), ConflictingVaultHash: foreign.Manifest.Hash(),
			Own: own, Conflicting: foreign, RecordedAt: store.now,
		})

		return insertErr
	})
	require.ErrorIs(t, err, errorz.StorageFailure)

	// Rows filed under another vault than their entries name, as storage
	// might hold them.
	store.holdLineage(t, other.VaultID, store.now)
	store.asWorker(t, other.VaultID, func(ctx context.Context) error {
		conflicting := lineageEntry(other.VaultID, 1, other.VaultHash, store.now)
		_, insertErr := store.versions.InsertConflict(ctx, other.VaultID, vault.Conflict{
			OwnVaultHash: foreign.Manifest.Hash(), ConflictingVaultHash: conflicting.Manifest.Hash(),
			Own: foreign, Conflicting: conflicting, RecordedAt: store.now,
		})

		return insertErr
	})

	_, err = store.owner.Exec(t.Context(), `UPDATE vault_pending_lineages SET vault_id = $2 WHERE vault_id = $1`,
		other.VaultID.UUID(), parent.VaultID.UUID())
	require.NoError(t, err)
	_, err = store.owner.Exec(t.Context(), `UPDATE vault_conflicts SET vault_id = $2 WHERE vault_id = $1`,
		other.VaultID.UUID(), parent.VaultID.UUID())
	require.NoError(t, err)

	_, _, err = store.versions.HeldLineage(t.Context(), parent.VaultID)
	require.ErrorIs(t, err, errorz.StorageFailure)

	_, err = store.versions.Conflicts(t.Context())
	require.ErrorIs(t, err, errorz.StorageFailure)
}

// The unit holding the held-lineage bound lock never waits on a lineage row
// another unit holds: a lineage that unit has deleted but not committed is
// passed over by the eviction, and a lineage for the same vault is refused
// rather than waited for. Both units complete.
func TestTheHeldLineageBoundNeverWaitsOnARowAnotherUnitHolds(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))
	held := make([]ids.VaultID, 0, vault.MaxHeldLineages)

	for index := range vault.MaxHeldLineages {
		vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
		held = append(held, vaultID)
		store.holdLineage(t, vaultID, store.now.Add(time.Duration(index)*time.Minute))
	}

	// The oldest, the one the next hold would evict, is deleted by another
	// unit that holds no bound lock and has not committed.
	deleter := store.secondWorker(t)
	release, deleted := heldUnit(t, deleter, func(ctx context.Context) error {
		_, err := postgres.NewVaultVersionRepo(deleter).DropHeldLineage(ctx, held[0])

		return err
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	root := func(vaultID ids.VaultID) []artifacts.LineageEntry {
		return []artifacts.LineageEntry{{Manifest: repositoryTestVaultManifest(vaultID.UUID()), Acceptances: nil}}
	}

	newcomer := ids.VaultID(uuid.Must(uuid.NewV7()))
	require.NoError(t, store.workerUnit.Do(ctx, func(ctx context.Context) error {
		return store.versions.HoldLineage(ctx, newcomer, root(newcomer), store.now.Add(time.Hour))
	}), "the eviction passes over the row the other unit holds")

	err := store.workerUnit.Do(ctx, func(ctx context.Context) error {
		return store.versions.HoldLineage(ctx, held[0], root(held[0]), store.now.Add(2*time.Hour))
	})
	require.ErrorIs(t, err, postgres.ErrHeldLineageBusy, "the vault's own row is not waited for")
	require.NotErrorIs(t, err, errorz.StorageFailure)

	release()
	require.NoError(t, <-deleted)

	require.Equal(t, vault.MaxHeldLineages, store.countRows(t, `SELECT count(*) FROM vault_pending_lineages`))
	require.False(t, store.heldLineage(t, held[0]), "the other unit's delete committed")
	require.True(t, store.heldLineage(t, newcomer))

	for _, vaultID := range held[1:] {
		require.True(t, store.heldLineage(t, vaultID), "no lineage beyond the bound was evicted")
	}
}

// A joining vault chosen for eviction that its managers decided on before
// the choice is checked again is kept, and the next oldest goes instead.
func TestAJoiningVaultDecidedOnceChosenIsKeptAndTheNextTried(t *testing.T) {
	t.Parallel()

	store := newVersionStore(t, newTestDatabase(t))

	// Seventeen undecided: sixteen once the oldest is decided, so room still
	// needs the next candidate.
	joining := make([]*vault.Vault, 0, vault.MaxUndecidedJoining+1)
	for index := range vault.MaxUndecidedJoining + 1 {
		joining = append(joining, store.joiningVault(t, store.now.Add(time.Duration(index)*time.Minute)))
	}

	pending := store.newcomerProposal(t, joining[0], nil, store.now)

	var locked []ids.VaultID

	postgres.SetJoiningVictimLocked(store.vaults, func(vaultID ids.VaultID) {
		locked = append(locked, vaultID)
		if len(locked) > 1 {
			return
		}

		// The managers' decision, committed before the eviction checks its
		// choice again.
		_, err := store.owner.Exec(t.Context(), `
			UPDATE vault_invitations
			SET manager_decision = 'rejected', manager_artifact_bytes = 'manager rejection',
			    manager_artifact_hash = $2, manager_decided_at = $3, updated_at = $3
			WHERE invitation_id = $1`,
			pending.invitation.InvitationID.UUID(), hashOf("manager rejection"), store.now)
		require.NoError(t, err)
	})

	require.True(t, store.roomForJoining(t))
	require.Equal(t, []ids.VaultID{joining[0].VaultID, joining[1].VaultID}, locked, "the first choice, then the next")

	require.True(t, store.vaultPresent(t, joining[0].VaultID), "the decided vault is kept")
	store.requireKept(t, pending)
	require.False(t, store.vaultPresent(t, joining[1].VaultID), "the next oldest goes instead")

	for _, value := range joining[2:] {
		require.True(t, store.vaultPresent(t, value.VaultID))
	}
}
