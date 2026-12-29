package transfertest_test

import (
	"crypto/sha256"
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
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// A world made through every ceremony passes every check of a world: see
// worldChecks.
func TestTheRealPathWorldPassesTheChecks(t *testing.T) {
	t.Parallel()
	pgtest.RealPath(t)

	worldChecks(t, func(t *testing.T, layout transfertest.Layout) *transfertest.World {
		t.Helper()

		return transfertest.BuildWorldOf(t, 3, backuptest.AnyTwo, layout)
	})
}

// A world reopened from its template passes the same checks as one made
// through every ceremony.
func TestTheTemplateWorldPassesTheSameChecks(t *testing.T) {
	t.Parallel()

	worldChecks(t, func(t *testing.T, layout transfertest.Layout) *transfertest.World {
		t.Helper()

		return transfertest.NewWorld(t, backuptest.AnyTwo, layout)
	})
}

// worldChecks runs, on a world of three parties under any two of them that
// made makes in either layout, every check of a world: every holder's share
// is its own share of the account's key, every party's copies of every seat
// decrypt (requireDecryptableCopies), and a restored try that every holder
// attested and every minimal quorum self-tested drafts a certificate that
// continues the account's (requireDraftsATestedTry).
func worldChecks(t *testing.T, makes func(*testing.T, transfertest.Layout) *transfertest.World) {
	t.Helper()

	for name, layout := range map[string]transfertest.Layout{
		"a second-layout world": transfertest.LayoutTwo, "a first-layout world": transfertest.LayoutOne,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			world := makes(t, layout)

			requireSharesOfTheKey(t, world)
			requireDecryptableCopies(t, world)
			requireDraftsATestedTry(t, world)
		})
	}
}

// requireSharesOfTheKey checks that every holder's share is its own share of
// the account's key: in the second layout the own public share it attested;
// in the first, the account's key read from every holder's share, and two
// signings, by the first two holders and by the last two, so that every
// holder signs with the share under its id at least once.
func requireSharesOfTheKey(t *testing.T, world *transfertest.World) {
	t.Helper()

	certificate := world.Account.Certificate
	suite := world.Account.Manifest.Protocol.Suite
	holders := make([]backuptest.Party, 0, len(world.Parties))

	for _, holder := range world.Holders() {
		holders = append(holders, holder.Party)
	}

	if certificate.Version == artifacts.AccountCertificateVersion2 {
		for _, holder := range holders {
			own, err := holder.Backend.OwnPublicShare(t.Context(), world.Account.Shares[holder.ID])
			require.NoError(t, err)

			attestation, err := artifacts.DecodeKeyAttestation(world.Account.Attested[holder.ID].Canonical)
			require.NoError(t, err)
			require.Equal(t, attestation.OwnPublicShare, own, "party %s holds another share", holder.ID)
		}

		return
	}

	for _, holder := range holders {
		key, err := holder.Backend.PublicKey(t.Context(), suite, world.Account.Shares[holder.ID])
		require.NoError(t, err)
		require.Equal(t, certificate.PublicKey, key, "party %s holds a share of another key", holder.ID)
	}

	digest := sha256.Sum256([]byte(t.Name()))
	backuptest.SignTogether(t, holders[:2], world.First, suite, world.Account.Shares, digest)
	backuptest.SignTogether(t, holders[1:], world.First, suite, world.Account.Shares, digest)
}

// requireDecryptableCopies checks that every party's stored copy of every
// seat opens with the recovery keys two other parties store, through
// cb-mpc's own decrypting calls: each of the two opens its sealed key with
// its own custodian and decrypts its leaf, the two decryptions restore a
// scalar, and the scalar attaches to the copy's public blob as the share of
// the copy's own public share. Every secret is made at run time and zeroed
// when the test ends; only booleans and lengths are compared.
func requireDecryptableCopies(t *testing.T, world *transfertest.World) {
	t.Helper()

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
