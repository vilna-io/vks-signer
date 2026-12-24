package backuptest

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The artifacts of one backup round as its holders make them: a recovery
// public key, the key set a holder builds from a round start's
// announcements, a holder's copy of its share and a holder's attestation.
// Each is made on the party's own backend and signed by the party's own
// custodian, at test time.

// RecoveryPublicKey is a fresh recovery public key of party's library; the
// private half is zeroed at once.
func RecoveryPublicKey(t *testing.T, party Party) []byte {
	t.Helper()

	public, private, err := party.Backend.GenerateRecoveryKey(t.Context())
	require.NoError(t, err)
	private.Zero()

	return public
}

// KeySet is the set a holder builds from keys under version: each
// announcement decoded and attributed to the identity key of the party among
// parties it names.
func KeySet(
	t *testing.T, version artifacts.VaultManifest, parties []Party, keys []pairing.SignedArtifact,
) artifacts.RecoveryKeySet {
	t.Helper()

	attributed := make([]artifacts.AttributedRecoveryKey, 0, len(keys))

	for _, signed := range keys {
		key, err := artifacts.DecodeRecoveryKey(signed.Canonical)
		require.NoError(t, err)

		key.IdentitySignature = signed.IdentitySignature

		index := slices.IndexFunc(parties, func(p Party) bool { return p.ID.UUID() == key.SignerID })
		require.GreaterOrEqual(t, index, 0, "an announcement names no party")

		attributed = append(attributed, artifacts.AttributedRecoveryKey{
			Key: key, IdentityPublicKey: parties[index].Identity.IdentityPublicKey,
		})
	}

	set, err := artifacts.NewRecoveryKeySet(version, attributed)
	require.NoError(t, err)

	return *set
}

// CopyMaking says how ShareCopy makes a holder's copy of its share of
// Account for the round RoundID under Version, VaultHash and KeySet.
type CopyMaking struct {
	Version   artifacts.VaultManifest
	VaultHash string
	KeySet    artifacts.RecoveryKeySet
	Account   Account
	RoundID   ids.RoundID
	// Seat, when set, is the seat the copy names, held or not; empty is the
	// party's own seat in Version.
	Seat string
	// Share, when set, is the share encrypted; nil is the party's share of
	// Account.
	Share mpc.Material
	// LabelSeat, when set, is the seat whose label the share is encrypted
	// under; empty is the seat the copy names.
	LabelSeat string
	// Change, when set, is applied to the copy before it is signed.
	Change func(*artifacts.ShareBackup)
	// CreatedAt is the copy's creation time.
	CreatedAt time.Time
}

// ShareCopy is party's copy made as making says, encrypted on party's own
// backend and signed by party.
func ShareCopy(t *testing.T, party Party, making CopyMaking) pairing.SignedArtifact {
	t.Helper()

	seat := making.Seat
	if seat == "" {
		var seated bool

		seat, seated = making.Version.SeatOf(party.ID.UUID())
		require.True(t, seated, "the party holds no seat in the version")
	}

	share := making.Share
	if share == nil {
		share = making.Account.Shares[party.ID]
	}

	labelSeat := making.LabelSeat
	if labelSeat == "" {
		labelSeat = seat
	}

	setHash := making.KeySet.Hash()

	label, err := artifacts.BackupLabel(making.Version.VaultID, making.Account.ID.UUID(), labelSeat,
		making.VaultHash, setHash)
	require.NoError(t, err)

	encrypted, err := party.Backend.EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: making.Version, KeySet: making.KeySet}, Label: label,
	}, share)
	require.NoError(t, err)

	value := artifacts.ShareBackup{
		Version: 0, VaultID: making.Version.VaultID, AccountID: making.Account.ID.UUID(), Seat: seat,
		SignerID: party.ID.UUID(), VaultHash: making.VaultHash, KeySetHash: setHash,
		RoundID: making.RoundID.UUID(), OwnPublicShare: encrypted.OwnPublicShare,
		PublicShare: encrypted.PublicShare, Ciphertext: encrypted.Ciphertext,
		CreatedAtUnixMs: making.CreatedAt.UnixMilli(), IdentitySignature: nil,
	}

	if making.Change != nil {
		making.Change(&value)
	}

	signed, err := party.Custodian.SignShareBackup(t.Context(), value)
	require.NoError(t, err)

	return pairing.SignedArtifact{Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature}
}

// AttestationMaking says what Attestation states: the round it names, the
// copies it lists and when it was made.
type AttestationMaking struct {
	VaultID    ids.VaultID
	AccountID  ids.AccountID
	VaultHash  string
	KeySetHash string
	RoundID    ids.RoundID
	Refs       []artifacts.BackupRef
	// Change, when set, is applied to the attestation before it is signed.
	Change    func(*artifacts.BackupAttestation)
	CreatedAt time.Time
}

// Attestation is party's signed attestation made as making says, paired
// with party's identity key as a round result carries it.
func Attestation(t *testing.T, party Party, making AttestationMaking) pairing.SignedBackupAttestation {
	t.Helper()

	value := artifacts.BackupAttestation{
		Version: 0, VaultID: making.VaultID.UUID(), AccountID: making.AccountID.UUID(),
		VaultHash: making.VaultHash, KeySetHash: making.KeySetHash, RoundID: making.RoundID.UUID(),
		SignerID: party.ID.UUID(), Backups: making.Refs, CreatedAtUnixMs: making.CreatedAt.UnixMilli(),
		IdentitySignature: nil,
	}

	if making.Change != nil {
		making.Change(&value)
	}

	signed, err := party.Custodian.SignBackupAttestation(t.Context(), value)
	require.NoError(t, err)

	return pairing.SignedBackupAttestation{
		Canonical: signed.Canonical, IdentitySignature: signed.IdentitySignature,
		IdentityPublicKey: bytes.Clone(party.Identity.IdentityPublicKey),
	}
}
