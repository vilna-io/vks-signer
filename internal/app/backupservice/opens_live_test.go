package backupservice_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	cbmpclib "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// The copy a round makes of the node's share is restored here with
// cb-mpc's own decrypting calls, which production code makes only through
// the adapter's restore calls, when a transfer restores a seat: the two
// other holders open their sealed recovery keys, each decrypts its leaf of
// the copy's first row, and the two decryptions together give back the
// private scalar of the share the node holds, which re-attaches to the
// copy's public blob. One holder's decryption alone does not.
//
// Every key, share and scalar is made at run time and zeroed however the
// test ends; the test compares them and never prints one.
func TestACopyMadeByARoundOpensWithTheStoredRecoveryKeys(t *testing.T) {
	t.Parallel()

	live := newWorld(t)

	holders := make([]sealedHolder, 0, len(live.members)-1)

	for _, member := range live.members {
		if member.ID == live.self.ID {
			continue
		}

		holder := sealRecoveryKey(t, member, live.vaultID)
		live.announced[member.ID] = live.announce(t, member, live.vaultID, holder.binding.Issue, holder.publicKey)
		holders = append(holders, holder)
	}

	require.Len(t, holders, 2)

	outcome := live.start(t, live.frame(t))
	requirePublished(t, outcome)

	copied, err := artifacts.DecodeShareBackup(outcome.Answer.Canonical)
	require.NoError(t, err)

	label, err := copied.Label()
	require.NoError(t, err)

	tree, names, err := cbmpc.AccessTreeForTest(live.current)
	require.NoError(t, err)

	opened := restore{tree: tree, ciphertext: copied.Ciphertext, label: []byte(label)}

	leaves := make([]string, 0, len(holders))
	decrypted := make([][]byte, 0, len(holders))

	for _, holder := range holders {
		seat, seated := live.current.SeatOf(holder.party.ID.UUID())
		require.True(t, seated)
		require.True(t, slices.Contains(names, seat), "the copy's tree has no leaf for a holder's seat")

		leaves = append(leaves, seat)
		decrypted = append(decrypted, opened.decryptLeaf(t, holder, seat))
	}

	// Two holders of the two-of-three version restore the node's scalar.
	rows, err := cbmpclib.PVEACAggregateToRestoreRow(nil, cbmpclib.CurveSecp256k1, tree, leaves, decrypted,
		opened.ciphertext, 0, opened.label)

	t.Cleanup(func() { cbmpclib.ZeroizeSlices(rows) })

	require.NoError(t, err)
	// Lengths only: a failing assertion must never print the scalars.
	require.Equal(t, 1, len(rows), "the copy encrypts one scalar") //nolint:testifylint // require.Len prints the rows

	held := live.heldScalar(t)
	require.True(t, bytes.Equal(held, rows[0]), "the restored scalar is not the share the node holds")

	attached, err := cbmpclib.ECDSAMPAttachPrivateScalar(copied.PublicShare, rows[0], copied.OwnPublicShare)

	t.Cleanup(func() { cbmpclib.Zeroize(attached) })

	require.NoError(t, err)

	share, err := cbmpclib.ECDSAMPGetPublicShareCompressed(attached)
	require.NoError(t, err)
	require.True(t, bytes.Equal(copied.OwnPublicShare, share),
		"the restored share does not answer the copy's own public share")

	// One holder alone is not a quorum of the version: the library refuses
	// to reconstruct, inside the protocol rather than on an argument.
	alone, err := cbmpclib.PVEACAggregateToRestoreRow(nil, cbmpclib.CurveSecp256k1, tree, leaves[:1],
		decrypted[:1], opened.ciphertext, 0, opened.label)

	t.Cleanup(func() { cbmpclib.ZeroizeSlices(alone) })

	require.Error(t, err)
	// The length only: a failing assertion must never print what came back.
	require.Zero(t, len(alone)) //nolint:testifylint // require.Empty prints the value
	requireQuorumRefused(t, err)
}

// sealedHolder is a holder's recovery key as the holder keeps it: the
// public key it announced and the private key sealed by its own custodian.
type sealedHolder struct {
	party     backuptest.Party
	binding   domainsigner.RecoveryKeyBinding
	publicKey []byte
	sealed    secret.Sealed
}

// sealRecoveryKey generates party's first recovery key of the vault on its
// own backend and seals the private key with its own custodian, zeroing the
// plaintext as it returns.
func sealRecoveryKey(t *testing.T, party backuptest.Party, vaultID ids.VaultID) sealedHolder {
	t.Helper()

	public, private, err := party.Backend.GenerateRecoveryKey(t.Context())
	defer private.Zero()

	require.NoError(t, err)

	binding := domainsigner.RecoveryKeyBinding{VaultID: vaultID, Issue: 1}

	sealed, err := party.Custodian.Recovery().Seal(t.Context(), binding, private)
	require.NoError(t, err)

	return sealedHolder{party: party, binding: binding, publicKey: public, sealed: sealed}
}

// restore is what every decryption of the copy's first row is made over.
type restore struct {
	tree       *cbmpclib.AccessStructure
	ciphertext []byte
	label      []byte
}

// decryptLeaf opens holder's sealed recovery key with its own custodian and
// decrypts the leaf of seat in the copy's first row. The opened key is
// zeroed as it returns, the decryption when the test ends.
func (r restore) decryptLeaf(t *testing.T, holder sealedHolder, seat string) []byte {
	t.Helper()

	private, err := holder.party.Custodian.Recovery().Open(t.Context(), holder.binding, holder.sealed)
	defer private.Zero()

	require.NoError(t, err)

	decrypted, err := cbmpclib.PVEACPartyDecryptRow(nil, cbmpclib.CurveSecp256k1, r.tree, r.ciphertext, 0, seat,
		private.Bytes(), r.label)

	t.Cleanup(func() { cbmpclib.Zeroize(decrypted) })

	require.NoError(t, err)
	require.NotEmpty(t, decrypted)

	return decrypted
}

// heldScalar is the private scalar of the share the node holds of the
// account: its stored sealed share, opened by its own custodian, with the
// scalar detached from the key blob inside. The opened share and the key
// blob are zeroed as it returns; the scalar is zeroed when the test ends.
func (w *world) heldScalar(t *testing.T) []byte {
	t.Helper()

	var stored *account.Material

	w.read(t, func(ctx context.Context) {
		var (
			found bool
			err   error
		)

		stored, found, err = postgres.NewMaterialRepo(w.owner).GetByAccountIDAndKeyEpoch(ctx, w.account.ID, 0)
		require.NoError(t, err)
		require.True(t, found)
	})

	sealed, err := secret.DecodeSealed(stored.SealedBytes)
	require.NoError(t, err)

	material, err := w.self.Custodian.Material().Open(t.Context(), domainsigner.MaterialBinding{
		AccountID:      stored.AccountID,
		KeyEpoch:       uint64(stored.KeyEpoch),
		Suite:          stored.Suite,
		BackendVersion: stored.BackendVersion,
	}, sealed)
	defer material.Zero()

	require.NoError(t, err)

	keyBlob, err := cbmpc.KeyBlobForTest(material)
	defer cbmpclib.Zeroize(keyBlob)

	require.NoError(t, err)

	public, scalar, err := cbmpclib.ECDSAMPDetachPrivateScalar(keyBlob)

	t.Cleanup(func() { cbmpclib.Zeroize(scalar) })

	require.NoError(t, err)
	require.NotEmpty(t, public)
	require.NotEmpty(t, scalar)

	return scalar
}

// requireQuorumRefused checks that err is the reconstruction's own refusal:
// cb-mpc's protocol-failure category, which its E_INSUFFICIENT for a leaf
// set the access tree does not accept falls in, reported by the aggregation
// call, and not a refusal of a malformed argument or share.
func requireQuorumRefused(t *testing.T, err error) {
	t.Helper()

	var failed *cbmpclib.Error
	require.ErrorAs(t, err, &failed)
	require.Equal(t, "PVEACAggregateToRestoreRow", failed.Op)

	require.ErrorIs(t, err, cbmpclib.ErrProtocolFailure)
	require.NotErrorIs(t, err, cbmpclib.ErrInvalidParameter, "refused as a bad argument")
	require.NotErrorIs(t, err, cbmpclib.ErrInvalidData, "refused as malformed data")
}
