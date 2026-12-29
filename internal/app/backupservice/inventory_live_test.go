package backupservice_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// An inventory names the copies the node holds of the asked account in the
// asked vault, each seat and copy once, and nothing of the other accounts of
// that vault or of another vault the node holds copies in.
func TestAnInventoryListsTheCopiesOfTheAskedAccountOnly(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	first := ids.VaultID(live.joined(t).Manifest.VaultID)
	second := ids.VaultID(live.joined(t).Manifest.VaultID)
	asked, sibling, foreign := newAccountID(), newAccountID(), newAccountID()
	seatA, seatB := newSeat(), newSeat()

	want := live.holdCopies(t, first, asked, seatA, seatB)
	want = append(want, live.holdCopies(t, first, asked, seatA)...)
	live.holdCopies(t, first, sibling, seatA, seatB)
	live.holdCopies(t, second, foreign, seatA)

	list, reason, err := live.rounds(t, time.Now).Inventory(t.Context(), first, asked)
	require.NoError(t, err)
	require.Empty(t, reason)
	require.NotNil(t, list)
	require.Equal(t, first, list.VaultID)
	require.Equal(t, asked, list.AccountID)
	require.ElementsMatch(t, want, list.Backups, "the list names other copies than the asked account's")
	require.Len(t, list.Backups, 3)
}

// An account the node holds no copy of in the vault is an empty list: one
// it never heard of, and one whose backup record it keeps without a copy.
func TestAnAccountWithoutCopiesIsAnEmptyList(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	vaultID := ids.VaultID(live.joined(t).Manifest.VaultID)
	recorded := newAccountID()
	live.holdCopies(t, vaultID, recorded)

	for name, accountID := range map[string]ids.AccountID{"unknown": newAccountID(), "recorded": recorded} {
		list, reason, err := live.rounds(t, time.Now).Inventory(t.Context(), vaultID, accountID)
		require.NoError(t, err, name)
		require.Empty(t, reason, name)
		require.NotNil(t, list, "%s: no list was answered", name)
		require.Equal(t, vaultID, list.VaultID, name)
		require.Equal(t, accountID, list.AccountID, name)
		require.Empty(t, list.Backups, name)
	}
}

// An account the node holds copies of under another vault is an empty list
// under this one: the list states what the node holds in the asked vault.
func TestAnAccountOfAnotherVaultIsAnEmptyList(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	holding := ids.VaultID(live.joined(t).Manifest.VaultID)
	asked := ids.VaultID(live.joined(t).Manifest.VaultID)
	accountID := newAccountID()
	live.holdCopies(t, holding, accountID, newSeat())

	list, reason, err := live.rounds(t, time.Now).Inventory(t.Context(), asked, accountID)
	require.NoError(t, err)
	require.Empty(t, reason)
	require.NotNil(t, list)
	require.Empty(t, list.Backups, "the copies of another vault were listed")
}

// A node lists nothing of a vault in which it holds no seat: one whose
// current final version gave its seat to another party, one it gave its
// seat up in, and one it holds no row of. It does not say what it still
// holds there.
func TestANonMemberGetsNoInventory(t *testing.T) {
	t.Parallel()

	live := newNode(t)

	replacedEntry := live.joined(t)
	replaced := ids.VaultID(replacedEntry.Manifest.VaultID)
	replacedAccount := newAccountID()
	live.holdCopies(t, replaced, replacedAccount, newSeat())
	live.replaceSeat(t, replacedEntry)

	givenUp := live.seatGivenUp(t)
	givenUpAccount := newAccountID()
	live.holdCopies(t, givenUp, givenUpAccount, newSeat())

	for name, asked := range map[string]struct {
		vaultID   ids.VaultID
		accountID ids.AccountID
	}{
		"a seat given to another party":    {replaced, replacedAccount},
		"a seat given up":                  {givenUp, givenUpAccount},
		"a vault the node holds no row of": {ids.VaultID(uuid.Must(uuid.NewV7())), replacedAccount},
	} {
		list, reason, err := live.rounds(t, time.Now).Inventory(t.Context(), asked.vaultID, asked.accountID)
		require.NoError(t, err, name)
		require.Nil(t, list, "%s: a list was answered", name)
		require.Equal(t, transfer.ReasonNotMember, reason, name)
	}
}

// A node that holds only a pending version of a vault, and no final one,
// holds no seat there: it answers no list, not even an empty one, for a
// first version its managers have not decided and for a later version that
// would seat the node while it is still joining. (It cannot hold a copy
// there either: copies are stored only under a vault's final version.)
func TestANodeWithOnlyAPendingVersionGetsNoInventory(t *testing.T) {
	t.Parallel()

	pgtest.RealPath(t)

	live := newNode(t)

	for name, vaultID := range map[string]ids.VaultID{
		"an undecided first version":  live.firstVersion(t, backuptest.StoreInvited),
		"a vault the node is joining": live.joining(t),
	} {
		list, reason, err := live.rounds(t, time.Now).Inventory(t.Context(), vaultID, newAccountID())
		require.NoError(t, err, name)
		require.Nil(t, list, "%s: a list was answered", name)
		require.Equal(t, transfer.ReasonNotMember, reason, name)
	}
}

// A vault marked restored from a backup is still listed, and the list
// names what the node holds now, no more and no less.
func TestARestoredVaultIsListedTruthfully(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	vaultID := ids.VaultID(live.joined(t).Manifest.VaultID)
	accountID := newAccountID()
	want := live.holdCopies(t, vaultID, accountID, newSeat(), newSeat())
	live.markRestored(t, vaultID)

	list, reason, err := live.rounds(t, time.Now).Inventory(t.Context(), vaultID, accountID)
	require.NoError(t, err)
	require.Empty(t, reason)
	require.NotNil(t, list, "the restored mark stopped the list")
	require.ElementsMatch(t, want, list.Backups)
}

// One list carries at most pairing.MaxInventoryEntries copies. A node that
// holds one more sends no list rather than one cut short; a node that holds
// exactly that many sends them all.
func TestMoreCopiesThanOneListCarriesGetNoAnswer(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	vaultID := ids.VaultID(live.joined(t).Manifest.VaultID)
	accountID := newAccountID()

	for _, held := range []int{pairing.MaxInventoryEntries + 1, pairing.MaxInventoryEntries} {
		store := &fixedInventory{entries: entriesOf(held)}
		rounds := live.rounds(t, time.Now, func(params *backupservice.RoundsParams) { params.Inventory = store })

		list, reason, err := rounds.Inventory(t.Context(), vaultID, accountID)
		require.NoError(t, err)

		if held > pairing.MaxInventoryEntries {
			require.Nil(t, list, "a list of %d copies was answered", held)
			require.Equal(t, transfer.ReasonInventoryTooLarge, reason)

			continue
		}

		require.Empty(t, reason)
		require.NotNil(t, list)
		require.Equal(t, store.entries, list.Backups, "a full list was not sent whole")
	}
}

// A failure of the node's own storage is an error, never a reason: the
// request is handled again when the hub sends it again.
func TestAStorageFaultIsAnErrorNotAnInventory(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	vaultID := ids.VaultID(live.joined(t).Manifest.VaultID)
	store := &fixedInventory{err: errors.Join(errorz.StorageFailure, errors.New("the database went away"))}
	rounds := live.rounds(t, time.Now, func(params *backupservice.RoundsParams) { params.Inventory = store })

	list, reason, err := rounds.Inventory(t.Context(), vaultID, newAccountID())
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Nil(t, list)
	require.Empty(t, reason)
}

// fixedInventory is the inventory read answering entries, or err.
type fixedInventory struct {
	entries []pairing.InventoryEntry
	err     error
}

func (f *fixedInventory) CopiesForInventory(
	context.Context,
	ids.VaultID,
	ids.AccountID,
) ([]pairing.InventoryEntry, error) {
	return f.entries, f.err
}

// entriesOf is count distinct entries, in the order a read gives them.
func entriesOf(count int) []pairing.InventoryEntry {
	entries := make([]pairing.InventoryEntry, 0, count)
	for range count {
		entries = append(entries, pairing.InventoryEntry{Seat: newSeat(), BackupHash: hashOfText(uuid.NewString())})
	}

	return entries
}

func newAccountID() ids.AccountID { return ids.AccountID(uuid.Must(uuid.NewV7())) }

func newSeat() string { return "urn:vks:seat:" + uuid.NewString() }

func hashOfText(text string) string {
	digest := sha256.Sum256([]byte(text))

	return "sha256:" + hex.EncodeToString(digest[:])
}

// holdCopies stores, through the product's repository and under the vault's
// lock, one attested round of accountID under vaultID holding a copy of
// each of seats, and returns what an inventory lists of them. The copies'
// bytes are placeholders: an inventory reads only their seats and hashes.
func (nd *node) holdCopies(
	t *testing.T, vaultID ids.VaultID, accountID ids.AccountID, seats ...string,
) []pairing.InventoryEntry {
	t.Helper()

	storedAt := time.Now().UTC().Truncate(time.Millisecond)
	roundID := ids.RoundID(uuid.Must(uuid.NewV7()))
	versionHash := hashOfText("version " + vaultID.String())

	set := artifacts.RecoveryKeySet{VaultID: vaultID.UUID(), VaultHash: versionHash}
	for index, seat := range seats {
		set.Entries = append(set.Entries, artifacts.RecoveryKeySetEntry{
			Seat: seat, SignerID: uuid.New(), Issue: uint64(index + 1), PublicKey: bytes.Repeat([]byte{0x10}, 65),
		})
	}

	copies := make([]backup.Copy, 0, len(seats))
	listed := make([]pairing.InventoryEntry, 0, len(seats))

	for _, seat := range seats {
		held := backup.Copy{
			AccountID: accountID,
			RoundID:   roundID,
			Seat:      seat,
			SignerID:  ids.NewSignerID(),
			BackupHash: hashOfText(
				"copy " + roundID.String() + " " + seat,
			),
			OwnPublicShare: bytes.Repeat([]byte{2}, 33),
			Artifact:       backup.Signed{Canonical: []byte("copy"), IdentitySignature: bytes.Repeat([]byte{0xb1}, 64)},
		}
		copies = append(copies, held)
		listed = append(listed, pairing.InventoryEntry{Seat: seat, BackupHash: held.BackupHash})
	}

	nd.inOwnerUnit(t, func(ctx context.Context) {
		_, found, err := postgres.NewVaultRepo(nd.owner).GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)
		require.True(t, found)

		store := postgres.NewBackupRepo(nd.owner)
		require.NoError(t, store.PutAccount(ctx, backup.AccountRounds{
			AccountID: accountID, VaultID: vaultID, GreatestRoundID: roundID,
		}, storedAt))

		if len(seats) == 0 {
			return
		}

		require.NoError(t, store.InsertRound(ctx, backup.Round{
			AccountID: accountID, RoundID: roundID, VaultID: vaultID, VaultHash: versionHash, KeySet: set,
			CertificateHash: hashOfText("certificate " + accountID.String()), State: backup.RoundStateStarted,
			StartedAt: storedAt,
		}))
		require.NoError(t, store.RecordAttestation(ctx, accountID, roundID, backup.Signed{
			Canonical: []byte("attestation"), IdentitySignature: bytes.Repeat([]byte{0xa1}, 64),
		}, copies, storedAt))
	})

	return listed
}
