package secret_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// Secrets already sealed on running nodes are authenticated under these exact
// bytes: the expected values are built here field by field, independently of
// the code under test, so any change to the material or key encoding fails.
func TestTheMaterialAADEncodingIsUnchanged(t *testing.T) {
	t.Parallel()

	rawSignerID := uuid.MustParse("018f159f-7c00-7000-8000-000000000001")
	rawAccountID := uuid.MustParse("018f159f-7c00-7000-8000-000000000002")
	signerID := ids.SignerID(rawSignerID)
	accountID := ids.AccountID(rawAccountID)

	got := secret.MaterialAAD(
		signerID,
		accountID,
		9,
		protocol.SuiteCBMPCEcdsaMPACv1,
		"cb-mpc/v1",
	).Canonical()

	want := canonical.New().
		String("MATERIAL").
		Bytes(rawSignerID[:]).
		Bytes(rawAccountID[:]).
		Uint64(9).
		String(string(protocol.SuiteCBMPCEcdsaMPACv1)).
		String("cb-mpc/v1").
		Uint64(1).
		Finish()

	require.Equal(t, want, got, "material AAD")

	var noAccount [16]byte
	for _, kind := range []string{"IDENTITY", "ENCRYPTION"} {
		got := secret.KeyAAD(secret.Kind(kind), signerID).Canonical()
		want := canonical.New().
			String(kind).
			Bytes(rawSignerID[:]).
			Bytes(noAccount[:]).
			Uint64(0).
			String("").
			String("").
			Uint64(0).
			Finish()

		require.Equal(t, want, got, "key AAD of kind %s", kind)
	}
}

func TestKeyAADAndMaterialAADNeverCollide(t *testing.T) {
	t.Parallel()

	signerID := ids.SignerID(uuid.New())
	key := secret.KeyAAD(secret.KindMaterial, signerID)
	material := secret.MaterialAAD(signerID, ids.AccountID{}, 0, "", "")

	require.False(t, bytes.Equal(key.Canonical(), material.Canonical()),
		"a key AAD and a material AAD encode to the same bytes")
}

func TestKindValuesAreStable(t *testing.T) {
	t.Parallel()

	require.Equal(t, []secret.Kind{
		secret.KindIdentity,
		secret.KindEncryption,
		secret.KindMaterial,
	}, secret.KindValues())
}
