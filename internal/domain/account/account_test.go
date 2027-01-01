package account_test

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

func TestNewAdoptsManifestAsProvisioning(t *testing.T) {
	t.Parallel()

	manifest := validManifest()
	vaultID := ids.VaultID(uuid.Must(uuid.NewV7()))
	now := time.Date(2026, time.September, 6, 10, 0, 0, 0, time.UTC)

	require.NoError(t, manifest.Validate(), "the fixture stays a manifest vks-core accepts")
	got, err := account.NewAccount(vaultID, manifest, now)
	require.NoError(t, err)

	require.Equal(t, ids.AccountID(manifest.AccountID), got.AccountID)
	require.Equal(
		t,
		vaultID,
		got.VaultID,
		"the vault id is the row-level name of the vault whose hash the manifest carries",
	)
	require.Equal(t, protocol.AddressFormatEVM, got.AddressFormat)
	require.Equal(t, protocol.FamilyEVM, got.Family)
	require.Equal(t, protocol.SuiteCBMPCEcdsaMPACv1, got.Suite)
	require.Equal(t, int64(manifest.KeyEpoch), got.KeyEpoch)
	require.Equal(t, account.StateProvisioning, got.State)
	require.Empty(t, got.PublicKey)
	require.False(t, got.Address.Valid)
	require.False(t, got.ActiveCertificateHash.Valid)
	require.Equal(t, now, got.CreatedAt)
	require.Equal(t, now, got.UpdatedAt)
}

// An account the node becomes a holder of through a change is provisioning
// at the change's key epoch, in the base's vault, with the base's public key
// and address and no active certificate.
func TestNewMovingIsProvisioningWithTheBasesKey(t *testing.T) {
	t.Parallel()

	manifest := validManifest()
	manifest.KeyEpoch = 3
	now := time.Date(2026, time.September, 6, 10, 0, 0, 0, time.UTC)
	base := &artifacts.AccountCertificate{
		VaultManifest: artifacts.VaultManifest{VaultID: uuid.Must(uuid.NewV7())},
		PublicKey:     []byte{0x02, 0x03}, Address: "0x0102",
	}

	got, err := account.NewMoving(manifest, base, now)
	require.NoError(t, err)

	require.Equal(t, ids.VaultID(base.VaultManifest.VaultID), got.VaultID)
	require.Equal(t, int64(3), got.KeyEpoch)
	require.Equal(t, account.StateProvisioning, got.State)
	require.Equal(t, base.PublicKey, got.PublicKey)
	require.Equal(t, null.From(base.Address), got.Address)
	require.False(t, got.ActiveCertificateHash.Valid)

	_, err = account.NewMoving(manifest, nil, now)
	require.ErrorIs(t, err, account.ErrNoBaseCertificate)
}

// TestManifestHashIsTheStorageSeam pins the one spelling difference between
// vks-core and this signer's storage: the artifact spells its hash
// "sha256:<digest>", the accounts column pins exactly the bare 64-hex digest,
// and ManifestHash/PrefixedHash are the whole seam between them.
func TestManifestHashIsTheStorageSeam(t *testing.T) {
	t.Parallel()

	manifest := validManifest()

	stored := account.ManifestHash(manifest)
	require.Len(t, stored, 64, "the stored form is the bare digest")
	require.Regexp(t, `^[0-9a-f]{64}$`, stored)
	require.Equal(t, manifest.Hash(), "sha256:"+stored)

	require.Equal(t, manifest.Hash(), account.PrefixedHash(stored))
	require.Equal(t, manifest.Hash(), account.PrefixedHash(manifest.Hash()),
		"PrefixedHash is idempotent on the artifact's own spelling")
}

func TestNewRefusesAnUndeclaredFamily(t *testing.T) {
	t.Parallel()

	manifest := validManifest()
	manifest.AddressFormat = "not-a-format"

	got, err := account.NewAccount(ids.VaultID(uuid.Must(uuid.NewV7())), manifest, time.UnixMilli(1).UTC())
	require.Nil(t, got)
	require.ErrorIs(t, err, account.ErrManifestFamilyUnknown)
}

func TestAccountCloneIsolatesTheProjection(t *testing.T) {
	t.Parallel()

	base, err := account.NewAccount(ids.VaultID(uuid.Must(uuid.NewV7())), validManifest(),
		time.UnixMilli(1).UTC())
	require.NoError(t, err)
	address := "0x9f26"
	certificate := "sha256:cc"
	base.State = account.StateActive
	base.Address = null.From(address)
	base.ActiveCertificateHash = null.From(certificate)
	base.PublicKey = []byte{0x01, 0x02}

	clone := base.Clone()
	clone.Address.Val = "0x0000"
	clone.ActiveCertificateHash = null.Null[string]{}
	clone.PublicKey[0] = 0xff

	require.Equal(t, "0x9f26", base.Address.Val)
	require.True(t, base.ActiveCertificateHash.Valid)
	require.Equal(t, "sha256:cc", base.ActiveCertificateHash.Val)
	require.Equal(t, []byte{0x01, 0x02}, base.PublicKey)

	require.Nil(t, (*account.Account)(nil).Clone())
}

func TestAccountSameImmutableInput(t *testing.T) {
	t.Parallel()

	manifest := validManifest()
	base, err := account.NewAccount(ids.VaultID(uuid.Must(uuid.NewV7())), manifest, time.UnixMilli(1).UTC())
	require.NoError(t, err)

	same, err := account.NewAccount(ids.VaultID(uuid.Must(uuid.NewV7())), manifest, time.UnixMilli(9).UTC())
	require.NoError(t, err)
	require.True(t, base.SameImmutableInput(same),
		"a different vault row or timestamp does not change which admission this is")

	revised := validManifest()
	revised.ExpiresAtUnixMs++
	other, err := account.NewAccount(ids.VaultID(revised.AccountID), revised, time.UnixMilli(1).UTC())
	require.NoError(t, err)
	require.False(t, base.SameImmutableInput(other))

	require.False(t, base.SameImmutableInput(nil))
	require.False(t, (*account.Account)(nil).SameImmutableInput(base))
}

func TestEpochCloneAndImmutableInput(t *testing.T) {
	t.Parallel()

	code := "dkg_failed"
	detail := "round two timed out"
	base := &account.Epoch{
		AccountID:     ids.AccountID(uuid.Must(uuid.NewV7())),
		KeyEpoch:      0,
		State:         account.EpochStateFailed,
		FailureCode:   null.From(code),
		FailureDetail: null.From(detail),
	}

	clone := base.Clone()
	clone.FailureCode.Val = "other"
	clone.FailureDetail = null.Null[string]{}
	require.Equal(t, "dkg_failed", base.FailureCode.Val)
	require.True(t, base.FailureDetail.Valid)

	same := base.Clone()
	require.True(t, base.SameImmutableInput(same))

	other := base.Clone()
	other.KeyEpoch = 1
	require.False(t, base.SameImmutableInput(other))

	require.False(t, base.SameImmutableInput(nil))
	require.Nil(t, (*account.Epoch)(nil).Clone())
}

func TestMaterialCloneAndImmutableInput(t *testing.T) {
	t.Parallel()

	base := &account.Material{
		AccountID:      ids.AccountID(uuid.Must(uuid.NewV7())),
		KeyEpoch:       0,
		State:          account.MaterialStatePending,
		SealedBytes:    []byte{0x01},
		SealedHash:     "sha256:aa",
		PublicKey:      []byte{0x02},
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		OwnPublicShare: []byte{0x02, 0x01},
	}

	same := base.Clone()
	require.True(t, base.SameImmutableInput(same))

	clone := base.Clone()
	clone.SealedBytes[0] = 0xff
	clone.PublicKey[0] = 0xff
	require.True(t, bytes.Equal([]byte{0x01}, base.SealedBytes), "the clone shares the sealed bytes")
	require.Equal(t, []byte{0x02}, base.PublicKey)
	require.False(t, base.SameImmutableInput(clone), "different sealed bytes are a conflict, not a re-reading")

	other := base.Clone()
	other.KeyEpoch = 3
	require.False(t, base.SameImmutableInput(other))

	otherRun := base.Clone()
	otherRun.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	require.False(t, base.SameImmutableInput(otherRun), "a share of another run is a conflict")

	otherShare := base.Clone()
	otherShare.OwnPublicShare[0] = 0xff
	require.Equal(t, []byte{0x02, 0x01}, base.OwnPublicShare)
	require.False(t, base.SameImmutableInput(otherShare), "another own public share is a conflict")

	require.False(t, base.SameImmutableInput(nil))
	require.Nil(t, (*account.Material)(nil).Clone())
}

func validManifest() artifacts.AccountManifest {
	manifest := artifacts.AccountManifest{
		Version:         artifacts.AccountManifestVersion,
		AccountID:       uuid.Must(uuid.NewV7()),
		VaultHash:       "sha256:" + hex64(0x0a),
		AddressFormat:   protocol.AddressFormatEVM,
		Suite:           protocol.SuiteCBMPCEcdsaMPACv1,
		KeyEpoch:        0,
		CreatedAtUnixMs: 1,
		ExpiresAtUnixMs: 2,
	}

	return manifest
}

func hex64(seed byte) string {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = seed
	}

	return hex.EncodeToString(digest)
}
