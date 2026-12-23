package backup_test

import (
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

func fingerprint(b byte) identity.Fingerprint {
	return identity.Fingerprint(fmt.Sprintf("sha256:%064x", b))
}

func TestPublishingSeatNeedsTheSameHolderAndKeys(t *testing.T) {
	t.Parallel()

	self := uuid.MustParse("0190a0b1-0000-7000-8000-0000000000b1")
	other := uuid.MustParse("0190a0b1-0000-7000-8000-0000000000b2")
	seat := "urn:vks:seat:0190a0b1-0000-7000-8000-0000000000c1"

	participant := func(signer uuid.UUID, seat string, identityKey, encryptionKey byte) artifacts.Participant {
		return artifacts.Participant{
			SignerID: signer, Seat: seat,
			IdentityKeyFingerprint: fingerprint(identityKey), EncryptionKeyFingerprint: fingerprint(encryptionKey),
		}
	}

	layout2 := func(participants ...artifacts.Participant) artifacts.VaultManifest {
		return artifacts.VaultManifest{Version: artifacts.VaultManifestVersion2, Participants: participants}
	}

	account := layout2(participant(self, seat, 1, 2))

	got, ok := backup.PublishingSeat(account, account, ids.SignerID(self))
	require.True(t, ok, "the same version")
	require.Equal(t, seat, got)

	_, ok = backup.PublishingSeat(account, layout2(participant(other, seat, 1, 2)), ids.SignerID(self))
	require.False(t, ok, "the signer holds no seat in the round's version")

	_, ok = backup.PublishingSeat(layout2(participant(other, seat, 3, 4)),
		layout2(participant(self, seat, 1, 2)), ids.SignerID(self))
	require.False(t, ok, "the seat's holder changed")

	_, ok = backup.PublishingSeat(account, layout2(participant(self, seat, 1, 9)), ids.SignerID(self))
	require.False(t, ok, "the same signer under another encryption fingerprint")

	_, ok = backup.PublishingSeat(account, layout2(participant(self, seat, 9, 2)), ids.SignerID(self))
	require.False(t, ok, "the same signer under another identity fingerprint")

	_, ok = backup.PublishingSeat(account,
		layout2(participant(self, "urn:vks:seat:0190a0b1-0000-7000-8000-0000000000c2", 1, 2)), ids.SignerID(self))
	require.False(t, ok, "the signer moved to another seat")

	first := artifacts.VaultManifest{
		Version:      artifacts.VaultManifestVersion1,
		Participants: []artifacts.Participant{participant(self, "", 1, 2), participant(other, "", 3, 4)},
	}
	kept := artifacts.PartyName(self)
	later := layout2(participant(self, kept, 1, 2), participant(other, artifacts.PartyName(other), 3, 4))

	got, ok = backup.PublishingSeat(first, later, ids.SignerID(self))
	require.True(t, ok, "a layout-2 version keeping the layout-1 seat name")
	require.Equal(t, kept, got)

	_, ok = backup.PublishingSeat(artifacts.VaultManifest{}, artifacts.VaultManifest{}, ids.SignerID{})
	require.False(t, ok, "empty versions")
}
