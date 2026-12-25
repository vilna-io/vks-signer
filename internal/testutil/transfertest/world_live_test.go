package transfertest_test

import (
	"slices"
	"testing"

	cbmpclib "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// Every party's stored copy of every seat opens with the recovery keys two
// other parties store, through cb-mpc's own decrypting calls: each of the two
// opens its sealed key with its own custodian and decrypts its leaf, the two
// decryptions restore a scalar, and the scalar attaches to the copy's public
// blob as the share of the copy's own public share. Every secret is made at
// run time and zeroed when the test ends; only booleans and lengths are
// compared.
func TestTheWorldLeavesDecryptableCopies(t *testing.T) {
	t.Parallel()

	for _, layout := range []transfertest.Layout{transfertest.LayoutTwo, transfertest.LayoutOne} {
		world := transfertest.NewWorld(t, backuptest.AnyTwo, layout)

		tree, names, err := cbmpc.AccessTreeForTest(world.Current)
		require.NoError(t, err)

		for _, holder := range world.Parties {
			copies := storedCopies(t, world, holder)
			require.Len(t, copies, len(world.Parties), "party %s holds no copy of every seat", holder.ID)

			for _, stored := range copies {
				opens(t, world, tree, names, stored)
			}
		}
	}
}

// storedCopies reads every copy party holds of the world's account.
func storedCopies(t *testing.T, world *transfertest.World, party *transfertest.Party) []backup.Copy {
	t.Helper()

	var round uuid.UUID
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(),
		"SELECT round_id FROM backup_rounds WHERE account_id = $1 AND state = 'confirmed'",
		world.Account.ID.UUID()).Scan(&round), "the world confirms one round")

	copies, err := postgres.NewBackupRepo(party.Owner).Copies(t.Context(), world.Account.ID, ids.RoundID(round))
	require.NoError(t, err)

	return copies
}

// opens decrypts stored with the stored recovery keys of the two parties of
// the world other than the copy's own holder, and checks that the restored
// scalar is the share of the copy's own public share.
func opens(
	t *testing.T,
	world *transfertest.World,
	tree *cbmpclib.AccessStructure,
	names []string,
	stored backup.Copy,
) {
	t.Helper()

	copied, err := artifacts.DecodeShareBackup(stored.Artifact.Canonical)
	require.NoError(t, err)

	label, err := copied.Label()
	require.NoError(t, err)

	var (
		leaves    []string
		decrypted [][]byte
	)

	for _, other := range world.Parties {
		if other.ID == stored.SignerID {
			continue
		}

		seat := world.SeatOf(t, other)
		require.True(t, slices.Contains(names, seat))

		leaves = append(leaves, seat)
		decrypted = append(decrypted, decryptLeaf(t, world, other, seat, copied.Ciphertext, label, tree))
	}

	require.Len(t, leaves, 2)

	rows, err := cbmpclib.PVEACAggregateToRestoreRow(nil, cbmpclib.CurveSecp256k1, tree, leaves, decrypted,
		copied.Ciphertext, 0, []byte(label))

	t.Cleanup(func() { cbmpclib.ZeroizeSlices(rows) })

	require.NoError(t, err)
	require.Equal(t, 1, len(rows), "the copy encrypts one scalar") //nolint:testifylint // require.Len prints the rows

	attached, err := cbmpclib.ECDSAMPAttachPrivateScalar(copied.PublicShare, rows[0], copied.OwnPublicShare)

	t.Cleanup(func() { cbmpclib.Zeroize(attached) })

	require.NoError(t, err, "the restored scalar is not the share of the copy's own public share")
}

// decryptLeaf opens party's stored recovery key of the vault with its own
// custodian and decrypts the leaf of seat; the opened key is zeroed as it
// returns, the decryption when the test ends.
func decryptLeaf(
	t *testing.T, world *transfertest.World, party *transfertest.Party, seat string, ciphertext []byte, label string,
	tree *cbmpclib.AccessStructure,
) []byte {
	t.Helper()

	key, found, err := postgres.NewRecoveryKeyRepo(party.Owner).Newest(t.Context(), world.VaultID())
	require.NoError(t, err)
	require.True(t, found)

	private, err := party.Custodian.Recovery().Open(t.Context(),
		domainsigner.RecoveryKeyBinding{VaultID: world.VaultID(), Issue: key.Issue}, key.Sealed)
	defer private.Zero()

	require.NoError(t, err)

	part, err := cbmpclib.PVEACPartyDecryptRow(nil, cbmpclib.CurveSecp256k1, tree, ciphertext, 0, seat,
		private.Bytes(), []byte(label))

	t.Cleanup(func() { cbmpclib.Zeroize(part) })

	require.NoError(t, err)
	require.NotEmpty(t, part)

	return part
}
