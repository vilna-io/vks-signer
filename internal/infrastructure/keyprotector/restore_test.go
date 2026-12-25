//nolint:testpackage // the zeroing test reaches the unexported opener with the recipient's own encryption key.
package keyprotector

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// partialBytes is the length of a decryption part the library produces.
const partialBytes = 32

// restoreParty is one signer of the test vault: its custodian, its stored
// identity and its seat.
type restoreParty struct {
	custodian *SignerCustodian
	bundle    *domainsigner.Bundle
	seat      string
}

// restoreWorld is a vault of three signers, each on a seat of its own, in
// a version that records their real fingerprints. issuer answers for the
// seat of holder; other is the third signer.
type restoreWorld struct {
	version artifacts.VaultManifest
	issuer  restoreParty
	holder  restoreParty
	other   restoreParty
}

func newRestoreWorld(t *testing.T) restoreWorld {
	t.Helper()

	parties := make([]restoreParty, 0, 3)
	for range 3 {
		custodian, bundle := openTestSigner(t, newSignerDataDir(t))
		parties = append(parties, restoreParty{
			custodian: custodian,
			bundle:    bundle,
			seat:      artifacts.NewSeat(uuid.Must(uuid.NewV7())),
		})
	}
	slices.SortFunc(parties, func(a, b restoreParty) int {
		left, right := a.bundle.SignerID.UUID(), b.bundle.SignerID.UUID()

		return bytes.Compare(left[:], right[:])
	})

	participants := make([]artifacts.Participant, 0, len(parties))
	members := make([]accessrule.SignerID, 0, len(parties))
	for _, party := range parties {
		participants = append(participants, artifacts.Participant{
			SignerID:                 party.bundle.SignerID.UUID(),
			Seat:                     party.seat,
			IdentityKeyFingerprint:   party.bundle.IdentityPublicKey.Fingerprint(),
			EncryptionKeyFingerprint: party.bundle.EncryptionPublicKey.Fingerprint(),
		})
		members = append(members, party.bundle.SignerID.UUID())
	}

	now := time.Now()
	version := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           uuid.Must(uuid.NewV7()),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            artifacts.ChangeCreated,
		Participants:      participants,
		AccessRule:        accessrule.Rule{Required: nil, Optional: members, Threshold: 2}.Canonicalize(),
		CreatedAtUnixMs:   now.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:   now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, version.Validate())

	return restoreWorld{version: version, issuer: parties[0], holder: parties[1], other: parties[2]}
}

// part is the issuer's answer for to's seat, with every field the caller of
// the custodian fills.
func (w restoreWorld) part(to restoreParty) artifacts.ShareRestorePart {
	return artifacts.ShareRestorePart{
		Version:             0,
		VaultID:             w.version.VaultID,
		AccountID:           uuid.New(),
		AccountManifestHash: artifact.Hash([]byte("an account manifest")),
		KeyEpoch:            1,
		Seat:                to.seat,
		AttemptID:           uuid.New(),
		BackupHash:          artifact.Hash([]byte("a share backup")),
		IssuerSignerID:      w.issuer.bundle.SignerID.UUID(),
		RecipientSignerID:   uuid.Nil,
		Refusal:             "",
		Part:                nil,
		CreatedAtUnixMs:     time.Now().UnixMilli(),
		IdentitySignature:   nil,
	}
}

func (w restoreWorld) seal(
	recipient envelope.EncryptionPublicKey,
	part artifacts.ShareRestorePart,
) transfer.RestoreSeal {
	return transfer.RestoreSeal{
		Version:         w.version,
		Recipient:       recipient,
		Suite:           protocol.SuiteCBMPCEcdsaMPACv1,
		ExpiresAtUnixMs: part.CreatedAtUnixMs + time.Minute.Milliseconds(),
	}
}

// sealTo has the issuer seal a fresh decryption part to to's seat and
// returns the decoded artifact with the partial it sealed.
func (w restoreWorld) sealTo(t *testing.T, to restoreParty) (*artifacts.ShareRestorePart, []byte) {
	t.Helper()

	partial := make([]byte, partialBytes)
	_, err := rand.Read(partial)
	require.NoError(t, err)

	part := w.part(to)
	signed, err := w.issuer.custodian.Restore().SealRestorePart(
		t.Context(), part, w.seal(to.bundle.EncryptionPublicKey, part), secret.WrapBuf(slices.Clone(partial)))
	require.NoError(t, err)

	return decodePart(t, signed), partial
}

func decodePart(t *testing.T, signed artifact.Signed) *artifacts.ShareRestorePart {
	t.Helper()

	decoded, err := artifacts.DecodeShareRestorePart(signed.Canonical)
	require.NoError(t, err)
	decoded.IdentitySignature = signed.IdentitySignature

	return decoded
}

func (w restoreWorld) issuers() map[uuid.UUID]identity.PublicKey {
	return map[uuid.UUID]identity.PublicKey{w.issuer.bundle.SignerID.UUID(): w.issuer.bundle.IdentityPublicKey}
}

// A part sealed to the key the version records for the seat's holder opens
// for that holder alone.
func TestASealedPartOpensOnlyForTheSeatsHolder(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t)
	part, partial := world.sealTo(t, world.holder)
	leaves := []artifacts.RestoreLeafPart{{Seat: world.issuer.seat, Part: part}}

	opened, err := world.holder.custodian.Restore().OpenRestoreParts(t.Context(), leaves, world.issuers())
	require.NoError(t, err)
	require.Len(t, opened, 1)
	require.True(t, bytes.Equal(partial, opened[0].Bytes()), "the holder opened another partial than was sealed")
	opened[0].Zero()

	opened, err = world.other.custodian.Restore().OpenRestoreParts(t.Context(), leaves, world.issuers())
	require.ErrorIs(t, err, ErrPartUnopened)
	require.Nil(t, opened, "a part opened for a signer it was not sealed to")
}

// The recipient key is the caller's to resolve, so a key the version does
// not record for the seat's holder is refused before anything is sealed.
func TestSealRestorePartRefusesARecipientKeyTheVersionDoesNotRecord(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t)
	part := world.part(world.holder)

	signed, err := world.issuer.custodian.Restore().SealRestorePart(
		t.Context(), part, world.seal(world.other.bundle.EncryptionPublicKey, part), secret.NewBuf(partialBytes))
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Empty(t, signed.Canonical, "a part sealed to an unrecorded key was returned")
	require.Empty(t, signed.IdentitySignature, "a part sealed to an unrecorded key was signed")
}

// The custodian signs a part, a refusal and an attestation only as itself,
// whatever signer the value names.
func TestTheIssuerIsAlwaysTheCustodiansOwnSigner(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t)
	foreign := world.other.bundle.SignerID.UUID()
	own := world.issuer.bundle.SignerID.UUID()

	part := world.part(world.holder)
	part.IssuerSignerID = foreign
	signed, err := world.issuer.custodian.Restore().SealRestorePart(
		t.Context(), part, world.seal(world.holder.bundle.EncryptionPublicKey, part), secret.NewBuf(partialBytes))
	require.NoError(t, err)
	sealed := decodePart(t, signed)
	require.Equal(t, own, sealed.IssuerSignerID)
	require.NoError(t, sealed.Verify(world.issuer.bundle.IdentityPublicKey))

	refusal := world.part(world.holder)
	refusal.IssuerSignerID = foreign
	refusal.Refusal = artifacts.RestoreRefusalCopyUnknown
	signed, err = world.issuer.custodian.Restore().SignRestoreRefusal(t.Context(), refusal)
	require.NoError(t, err)
	refused := decodePart(t, signed)
	require.Equal(t, own, refused.IssuerSignerID)
	require.Equal(t, artifacts.RestoreRefusalCopyUnknown, refused.Refusal)
	require.NoError(t, refused.Verify(world.issuer.bundle.IdentityPublicKey))

	// The generator of secp256k1, compressed: a valid point and no key.
	ownPublicShare := []byte{
		0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
		0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
	}
	signed, err = world.issuer.custodian.Restore().SignShareRestoreAttestation(t.Context(),
		artifacts.ShareRestoreAttestation{
			Version:             0,
			VaultID:             part.VaultID,
			AccountID:           part.AccountID,
			AccountManifestHash: part.AccountManifestHash,
			KeyEpoch:            part.KeyEpoch,
			Seat:                world.issuer.seat,
			AttemptID:           part.AttemptID,
			BackupHash:          part.BackupHash,
			SignerID:            foreign,
			Refusal:             "",
			OwnPublicShare:      ownPublicShare,
			CreatedAtUnixMs:     part.CreatedAtUnixMs,
			IdentitySignature:   nil,
		})
	require.NoError(t, err)
	attestation, err := artifacts.DecodeShareRestoreAttestation(signed.Canonical)
	require.NoError(t, err)
	attestation.IdentitySignature = signed.IdentitySignature
	require.Equal(t, own, attestation.SignerID)
	require.NoError(t, attestation.Verify(world.issuer.bundle.IdentityPublicKey))
}

// Two seals of the same input are two envelopes, each with a message id of
// its own.
func TestEveryPartHasItsOwnMessageID(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t)
	part := world.part(world.holder)
	seal := world.seal(world.holder.bundle.EncryptionPublicKey, part)

	first, err := world.issuer.custodian.Restore().SealRestorePart(t.Context(), part, seal, secret.NewBuf(partialBytes))
	require.NoError(t, err)
	second, err := world.issuer.custodian.Restore().
		SealRestorePart(t.Context(), part, seal, secret.NewBuf(partialBytes))
	require.NoError(t, err)

	firstID, secondID := decodePart(t, first).Part.Header.MessageID, decodePart(t, second).Part.Header.MessageID
	require.NotEqual(t, uuid.Nil, firstID)
	require.NotEqual(t, firstID, secondID)
}

// A part with nothing to seal, or one whose deadline is not after its
// creation, is refused before anything is sealed.
func TestSealRestorePartRefusesNoPartialAndAnElapsedDeadline(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t)
	part := world.part(world.holder)
	seal := world.seal(world.holder.bundle.EncryptionPublicKey, part)

	signed, err := world.issuer.custodian.Restore().SealRestorePart(t.Context(), part, seal, nil)
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Empty(t, signed.Canonical)

	elapsed := seal
	elapsed.ExpiresAtUnixMs = part.CreatedAtUnixMs
	signed, err = world.issuer.custodian.Restore().
		SealRestorePart(t.Context(), part, elapsed, secret.NewBuf(partialBytes))
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Empty(t, signed.Canonical)
}

// When a later part does not open, or is missing, every part opened before
// it is zeroed before the failure is reported.
func TestOpenRestorePartsZeroesWhatItOpenedOnFailure(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t)
	theirs, _ := world.sealTo(t, world.other)

	for name, second := range map[string]*artifacts.ShareRestorePart{
		"sealed to another signer": theirs,
		"missing":                  nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			mine, _ := world.sealTo(t, world.holder)
			leaves := []artifacts.RestoreLeafPart{
				{Seat: world.issuer.seat, Part: mine},
				{Seat: world.issuer.seat, Part: second},
			}

			opened := make([]*secret.Buf, len(leaves))
			recipient := envelope.EncryptionPrivateKey(world.holder.custodian.keys.encryption.Bytes())

			err := openLeaves(leaves, world.issuers(), recipient, opened)
			require.ErrorIs(t, err, ErrPartUnopened)
			require.NotNil(t, opened[0], "the first part did not open")
			require.Equal(t, partialBytes, opened[0].Len())
			require.True(t, bytes.Equal(make([]byte, partialBytes), opened[0].Bytes()),
				"an opened part outlived the failure")
			require.Nil(t, opened[1])
		})
	}
}

// A closed custodian opens, seals and signs nothing for a restore, and says
// it is closed.
func TestAClosedCustodianRestoresNothing(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t)
	part, _ := world.sealTo(t, world.holder)
	restore := world.holder.custodian.Restore()

	binding := domainsigner.RecoveryKeyBinding{VaultID: ids.VaultID(world.version.VaultID), Issue: 1}
	sealedKey, err := world.holder.custodian.Recovery().Seal(t.Context(), binding, secret.NewBuf(partialBytes))
	require.NoError(t, err)

	require.NoError(t, world.holder.custodian.Close(t.Context()))

	_, err = restore.OpenRecoveryKey(t.Context(), binding, sealedKey)
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian opened a recovery key")

	sealing := world.part(world.issuer)
	_, err = restore.SealRestorePart(t.Context(), sealing,
		world.seal(world.issuer.bundle.EncryptionPublicKey, sealing), secret.NewBuf(partialBytes))
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian sealed a part")

	refusal := world.part(world.issuer)
	refusal.Refusal = artifacts.RestoreRefusalCopyUnknown
	_, err = restore.SignRestoreRefusal(t.Context(), refusal)
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian signed a refusal")

	_, err = restore.OpenRestoreParts(t.Context(),
		[]artifacts.RestoreLeafPart{{Seat: world.issuer.seat, Part: part}}, world.issuers())
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian opened a part")

	_, err = restore.SignShareRestoreAttestation(t.Context(), artifacts.ShareRestoreAttestation{
		Version:             0,
		VaultID:             sealing.VaultID,
		AccountID:           sealing.AccountID,
		AccountManifestHash: sealing.AccountManifestHash,
		KeyEpoch:            sealing.KeyEpoch,
		Seat:                world.holder.seat,
		AttemptID:           sealing.AttemptID,
		BackupHash:          sealing.BackupHash,
		SignerID:            uuid.Nil,
		Refusal:             artifacts.RestoreAttestationBackupInvalid,
		OwnPublicShare:      nil,
		CreatedAtUnixMs:     sealing.CreatedAtUnixMs,
		IdentitySignature:   nil,
	})
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian signed an attestation")

	_, err = restore.SealMaterial(t.Context(), domainsigner.MaterialBinding{
		AccountID:      ids.AccountID(sealing.AccountID),
		KeyEpoch:       sealing.KeyEpoch,
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		BackendVersion: "a backend version",
	}, secret.NewBuf(partialBytes))
	require.ErrorIs(t, err, errorz.StorageFailure, "a closed custodian sealed material")

	_, err = restore.OpenMaterial(t.Context(), domainsigner.MaterialBinding{
		AccountID:      ids.AccountID(sealing.AccountID),
		KeyEpoch:       sealing.KeyEpoch,
		Suite:          protocol.SuiteCBMPCEcdsaMPACv1,
		BackendVersion: "a backend version",
	}, sealedKey)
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

	world := newRestoreWorld(t)
	restore := world.holder.custodian.Restore()

	signed, err := restore.SignKeyAttestation(t.Context(), carriedAttestation(t, world.other.bundle.SignerID.UUID()))
	require.NoError(t, err)

	attestation, err := artifacts.DecodeKeyAttestation(signed.Canonical)
	require.NoError(t, err)
	attestation.IdentitySignature = signed.IdentitySignature

	profile, known := keyprofile.For(protocol.SuiteCBMPCEcdsaMPACv1)
	require.True(t, known)
	require.NoError(t, attestation.Verify(world.holder.bundle.IdentityPublicKey, profile))
	require.Equal(t, world.holder.bundle.SignerID.UUID(), attestation.SignerID)
	require.Equal(t, artifacts.KeyOriginCarried, attestation.Origin)

	binding := domainsigner.MaterialBinding{
		AccountID: ids.AccountID(uuid.Must(uuid.NewV7())), KeyEpoch: 0,
		Suite: protocol.SuiteCBMPCEcdsaMPACv1, BackendVersion: "a backend version",
	}
	share := secret.NewBuf(partialBytes)
	_, err = rand.Read(share.Bytes())
	require.NoError(t, err)

	sealed, err := world.holder.custodian.Material().Seal(t.Context(), binding, share)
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
