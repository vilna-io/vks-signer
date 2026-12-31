//nolint:testpackage // opens a signer through the unexported test signer of the custodian tests.
package keyprotector

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// shareBytes is the length of the test shares the capability seals.
const shareBytes = 32

// A closed custodian's transfer capability seals, opens and signs nothing.
func TestAClosedRestoreCapabilityDoesNothing(t *testing.T) {
	t.Parallel()

	custodian, _ := openTestSigner(t, newSignerDataDir(t))
	restore := custodian.Restore()

	binding := domainsigner.MaterialBinding{
		AccountID:      ids.AccountID(uuid.Must(uuid.NewV7())),
		KeyEpoch:       1,
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		BackendVersion: "a backend version",
	}
	sealed, err := custodian.Material().Seal(t.Context(), binding, secret.NewBuf(shareBytes))
	require.NoError(t, err)

	require.NoError(t, custodian.Close(t.Context()))

	_, err = restore.SealMaterial(t.Context(), binding, secret.NewBuf(shareBytes))
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian sealed material")

	_, err = restore.OpenMaterial(t.Context(), binding, sealed)
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian opened material")

	_, err = restore.SignKeyAttestation(t.Context(), carriedAttestation(t, uuid.Nil))
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian signed a key attestation")
}

// carriedAttestation is a key attestation of a carried share, with every
// field its caller fills and signerID as the signer it names.
func carriedAttestation(t *testing.T, signerID uuid.UUID) artifacts.KeyAttestation {
	t.Helper()

	// The secp256k1 generator, uncompressed and compressed: valid points and
	// no key.
	publicKey, err := hex.DecodeString("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
		"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
	require.NoError(t, err)
	ownPublicShare, err := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	require.NoError(t, err)

	return artifacts.KeyAttestation{
		Version:             0,
		AccountID:           uuid.New(),
		AccountManifestHash: artifact.Hash([]byte("an account manifest")),
		KeyEpoch:            1,
		AttemptID:           uuid.New(),
		PublicKey:           publicKey,
		Address:             "an address",
		SignerID:            signerID,
		Seat:                artifacts.SeatPrefix + uuid.NewString(),
		OwnPublicShare:      ownPublicShare,
		Origin:              artifacts.KeyOriginCarried,
		BaseCertificateHash: artifact.Hash([]byte("a base certificate")),
		IdentityPublicKey:   nil,
		CreatedAtUnixMs:     1,
		IdentitySignature:   nil,
	}
}

// The restore capability signs a key attestation of a transfer as this
// signer, whatever signer the value names, and opens a share the material
// custody sealed under the same binding and no other.
func TestTheRestoreCapabilityAttestsAndOpensAsThisSigner(t *testing.T) {
	t.Parallel()

	custodian, bundle := openTestSigner(t, newSignerDataDir(t))
	restore := custodian.Restore()

	signed, err := restore.SignKeyAttestation(t.Context(), carriedAttestation(t, uuid.Must(uuid.NewV7())))
	require.NoError(t, err)

	attestation, err := artifacts.DecodeKeyAttestation(signed.Canonical)
	require.NoError(t, err)
	attestation.IdentitySignature = signed.IdentitySignature

	profile, known := keyprofile.For(protocol.SuiteCBMPCEcdsaMPACv1)
	require.True(t, known)
	require.NoError(t, attestation.Verify(bundle.IdentityPublicKey, profile))
	require.Equal(t, bundle.SignerID.UUID(), attestation.SignerID)
	require.Equal(t, artifacts.KeyOriginCarried, attestation.Origin)

	binding := domainsigner.MaterialBinding{
		AccountID: ids.AccountID(uuid.Must(uuid.NewV7())), KeyEpoch: 0,
		Suite: protocol.SuiteCBMPCEcdsaMPACv1, BackendVersion: "a backend version",
	}
	share := secret.NewBuf(shareBytes)
	_, err = rand.Read(share.Bytes())
	require.NoError(t, err)

	sealed, err := custodian.Material().Seal(t.Context(), binding, share)
	require.NoError(t, err)

	opened, err := restore.OpenMaterial(t.Context(), binding, sealed)
	require.NoError(t, err)
	t.Cleanup(opened.Zero)
	require.True(t, bytes.Equal(share.Bytes(), opened.Bytes()), "the share opened is not the one sealed")

	other := binding
	other.KeyEpoch = 1
	_, err = restore.OpenMaterial(t.Context(), other, sealed)
	require.Error(t, err, "a share opened under another binding")
	share.Zero()
}
