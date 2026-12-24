package cbmpc_test

import (
	"bytes"
	"testing"

	cbmpclib "github.com/coinbase/cb-mpc-go/pkg/mpc"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// TestTheTestSeamsMatchWhatEncryptShareUses holds the two seams a restore test
// builds on to what EncryptShare really does: a copy verifies under the seam's
// tree and leaf names, and the seam's key blob is the one the material holds.
func TestTheTestSeamsMatchWhatEncryptShareUses(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	backend := cbmpc.New()
	holder := vault.roster[0]
	made := vault.encrypt(t, backend, holder, vault.keySet(t, backend))
	material := vault.shares[holder].Material

	tree, names, err := cbmpc.AccessTreeForTest(vault.version)
	require.NoError(t, err)

	keys := make([][]byte, len(names))

	for i, name := range names {
		for _, entry := range made.set.Entries {
			if entry.Seat == name {
				keys[i] = entry.PublicKey
			}
		}

		require.NotNilf(t, keys[i], "the key set has no key for leaf %d", i)
	}

	require.NoError(t, cbmpclib.PVEACVerify(nil, cbmpclib.CurveSecp256k1, tree, names, keys,
		made.share.Ciphertext, [][]byte{made.share.OwnPublicShare}, []byte(made.label)))

	keyBlob, err := cbmpc.KeyBlobForTest(material)
	require.NoError(t, err)

	defer cbmpclib.Zeroize(keyBlob)

	share, err := cbmpclib.ECDSAMPGetPublicShareCompressed(keyBlob)
	require.NoError(t, err)

	own, err := backend.OwnPublicShare(t.Context(), material)
	require.NoError(t, err)
	require.Equal(t, own, share)

	// The blob is a copy: changing it leaves the material as it was.
	before := bytes.Clone(material.Bytes())
	defer clear(before)

	keyBlob[0] ^= 0xff

	require.True(t, bytes.Equal(before, material.Bytes()), "the seam's key blob aliases the material")
}
