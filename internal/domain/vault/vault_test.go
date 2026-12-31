package vault_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
)

func TestNewVaultAdoptsManifestAsInvited(t *testing.T) {
	t.Parallel()

	manifest := validManifest()
	receivedAt := time.Date(2026, time.September, 6, 8, 0, 0, 0, time.UTC)
	expiresAt := time.Date(2026, time.September, 6, 9, 0, 0, 0, time.UTC)

	got, err := vault.NewVault(
		vault.Params{VaultID: ids.VaultID(manifest.VaultID), Manifest: manifest, ExpiresAt: expiresAt}, receivedAt)
	require.NoError(t, err)

	require.Equal(t, vault.StateInvited, got.State)
	require.Equal(t, manifest.Hash(), got.VaultHash, "the vault hash is the manifest's own hash")
	require.Equal(t, receivedAt, got.ReceivedAt)
	require.Equal(t, expiresAt, got.ExpiresAt)
	require.False(t, got.DecidedAt.Valid, "a fresh invitation carries no decision")
	require.Nil(t, got.Acceptance)
}

// A window that closes at or before the instant the manifest arrived is an
// invitation nobody could answer; the vaults table refuses it too.
func TestNewVaultRefusesAWindowThatIsNotOpen(t *testing.T) {
	t.Parallel()

	manifest := validManifest()
	now := time.Date(2026, time.September, 6, 8, 0, 0, 0, time.UTC)

	for _, expiresAt := range []time.Time{now.Add(-time.Hour), now} {
		got, err := vault.NewVault(
			vault.Params{VaultID: ids.VaultID(manifest.VaultID), Manifest: manifest, ExpiresAt: expiresAt}, now)

		require.ErrorIs(t, err, vault.ErrInvalidVault)
		require.Nil(t, got)
	}
}

func TestCloneIsolatesRosterAndAcceptance(t *testing.T) {
	t.Parallel()

	original := fakevault.New(ids.VaultID(uuid.Must(uuid.NewV7())), validManifest(),
		time.UnixMilli(1).UTC(), time.UnixMilli(2).UTC())
	decidedAt := time.UnixMilli(3).UTC()
	original.State = vault.StateAccepted
	original.DecidedAt = null.From(decidedAt)
	original.Acceptance = &vault.StoredAcceptance{
		Source:        vault.DecisionSourceManager,
		ArtifactBytes: []byte{0x01, 0x02},
		ArtifactHash:  "sha256:aa",
		DecidedAt:     decidedAt,
	}

	clone := original.Clone()

	// Mutating the original's roster and artifact through the source must not
	// reach the clone: that is the whole point of hand-cloning the
	// Participants slice vks-core's value-shaped manifest leaves shared.
	original.Manifest.Participants[0].SignerID = uuid.Must(uuid.NewV7())
	original.Acceptance.ArtifactBytes[0] = 0xff

	require.Len(t, clone.Manifest.Participants, 2)
	require.NotEqual(t, original.Manifest.Participants[0].SignerID, clone.Manifest.Participants[0].SignerID,
		"the clone's roster is shared with the original's")
	require.Equal(t, []byte{0x01, 0x02}, clone.Acceptance.ArtifactBytes,
		"the clone's decision artifact is shared with the original's")

	// And the pointer fields are separate values, not aliases.
	require.Equal(t, original.DecidedAt, clone.DecidedAt)
	require.True(t, original.DecidedAt.Valid)
}

func TestSameManifestJudgesByCanonicalBytes(t *testing.T) {
	t.Parallel()

	manifest := validManifest()
	left := fakevault.New(ids.VaultID(manifest.VaultID), manifest,
		time.UnixMilli(1).UTC(), time.UnixMilli(2).UTC())

	// A row carrying an independent copy of the same roster judges as the same
	// manifest: equality is over the canonical bytes, not over slice identity.
	same := *left
	same.Manifest.Participants = append([]artifacts.Participant(nil), manifest.Participants...)
	require.True(t, left.SameManifest(&same))

	other := validManifest()
	other.ExpiresAtUnixMs++
	right := fakevault.New(ids.VaultID(other.VaultID), other,
		time.UnixMilli(1).UTC(), time.UnixMilli(2).UTC())
	require.False(t, left.SameManifest(right))
}

func TestSameImmutableInput(t *testing.T) {
	t.Parallel()

	base := fakevault.New(ids.VaultID(uuid.Must(uuid.NewV7())), validManifest(),
		time.UnixMilli(1).UTC(), time.UnixMilli(2).UTC())

	same := *base
	require.True(t, base.SameImmutableInput(&same))

	restamped := *base
	restamped.ReceivedAt = time.UnixMilli(9).UTC()
	require.False(t, base.SameImmutableInput(&restamped),
		"a different window is a different invitation, not a re-reading")

	require.False(t, base.SameImmutableInput(nil))
	require.False(t, (*vault.Vault)(nil).SameImmutableInput(base))
}

func validManifest() artifacts.VaultManifest {
	first := uuid.Must(uuid.NewV7())
	second := uuid.Must(uuid.NewV7())

	return artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion2,
		VaultID: uuid.Must(uuid.NewV7()),
		Change:  artifacts.ChangeCreated,
		Participants: []artifacts.Participant{
			{
				SignerID:                 first,
				Seat:                     artifacts.NewSeat(first),
				IdentityKeyFingerprint:   fingerprintOf(first, "identity"),
				EncryptionKeyFingerprint: fingerprintOf(first, "encryption"),
			},
			{
				SignerID: second, Seat: artifacts.NewSeat(second),
				IdentityKeyFingerprint:   fingerprintOf(second, "identity"),
				EncryptionKeyFingerprint: fingerprintOf(second, "encryption"),
			},
		},
		AccessRule: accessrule.Rule{
			Required:  []uuid.UUID{first},
			Optional:  []uuid.UUID{second},
			Threshold: 1,
		},
		CreatedAtUnixMs: 1,
		ExpiresAtUnixMs: 2,
	}
}

func fingerprintOf(id uuid.UUID, half string) identity.Fingerprint {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(half))
	_, _ = hasher.Write(id[:])

	return identity.Fingerprint("sha256:" + hex.EncodeToString(hasher.Sum(nil)))
}
