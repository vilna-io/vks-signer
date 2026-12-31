package vaultservice_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Idempotency and conflict are claims about a durable boundary, so these run
// against a real database: the fakes cannot show that a repeat wrote no second
// row, and a schema constraint cannot show that a conflict wrote no audit
// event of its own.

// The same announcement twice converges on one row and one audit event. A Hub
// reconciliation pass re-announces every due vault, so an ingress that
// appended per announcement would grow the evidence chain at the Hub's tick
// rate rather than at the rate things happen.
func TestAnnouncingOneManifestTwiceWritesOneRowAndOneEvent(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	announcements := live.service.announcements
	manifest := live.manifest()

	first, err := announcements.Announce(t.Context(), manifest)
	require.NoError(t, err)

	second, err := announcements.Announce(t.Context(), manifest)
	require.NoError(t, err)

	require.Equal(t, first.VaultID, second.VaultID, "a repeat minted a second vault")
	require.Equal(t, first.VaultHash, second.VaultHash)
	require.Len(t, live.auditEvents(t), 1, "a re-announced vault grew the audit chain")
}

// One vault identity with DIFFERENT canonical bytes is refused, and the row
// that is there is left exactly as it was.
func TestAnnouncingOneVaultIdentityWithDifferentBytesIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	announcements := live.service.announcements
	manifest := live.manifest()

	stored, err := announcements.Announce(t.Context(), manifest)
	require.NoError(t, err)

	// Same vault id, revised window: different canonical bytes, different
	// hash, one identity the row already owns.
	drifted := manifest
	drifted.ExpiresAtUnixMs += 60_000

	_, err = announcements.Announce(t.Context(), drifted)
	require.ErrorIs(t, err, errorz.VaultImmutableMismatch,
		"one vault identity was announced twice with different bytes and not refused as a mismatch")

	after, err := live.service.Find(t.Context(), stored.VaultID)
	require.NoError(t, err)
	require.Equal(t, stored.VaultHash, after.Item.VaultHash,
		"a refused announcement overwrote the stored manifest")
	require.Equal(t, string(vault.StateInvited), after.Item.State)
	require.Len(t, live.auditEvents(t), 1, "the refusal wrote a second reception event")
}

// The announcement records the event its own name says, once.
func TestAFirstAnnouncementRecordsTheReception(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	announcements := live.service.announcements

	_, err := announcements.Announce(t.Context(), live.manifest())
	require.NoError(t, err)

	events := live.auditEvents(t)
	require.Len(t, events, 1)
	require.Equal(t, string(audit.EventTypeVaultInvited), events[0].EventType)
}

// manifest re-bases the fixture onto the live identity's own roster: the
// announcement path refuses a vault this signer is not in, so the manifest a
// live announce carries must name the signer the live identity answers as.
func (l *liveVaults) manifest() artifacts.VaultManifest {
	manifest := testManifest()

	// The entry is the identity's OWN fingerprints, not fixture bytes: the
	// announcement gate requires the roster to enrol this signer under the keys
	// it actually holds, so a placeholder here would be refused as an
	// impersonation.
	manifest.Participants = append(slices.Clone(manifest.Participants), artifacts.Participant{
		SignerID:                 l.identity.metadata.SignerID.UUID(),
		Seat:                     artifacts.NewSeat(l.identity.metadata.SignerID.UUID()),
		IdentityKeyFingerprint:   l.identity.metadata.IdentityFingerprint,
		EncryptionKeyFingerprint: l.identity.metadata.EncryptionFingerprint,
	})
	slices.SortFunc(manifest.Participants, func(a, b artifacts.Participant) int {
		return bytes.Compare(a.SignerID[:], b.SignerID[:])
	})
	manifest.AccessRule.Required = manifest.ParticipantIDs()

	return manifest
}

// A first version announced for a vault this node is only joining through a
// later version is refused as a vault the node is joining, whether it is the
// first version the node holds for it or another one, and leaves no row and
// no audit event: nothing that cannot be deleted may name such a vault.
func TestAFirstVersionOfAJoiningVaultIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	announcements := live.service.announcements

	root := live.manifest()
	received := testNow().Add(-time.Minute)

	require.NoError(t, live.manager.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := live.repo.InsertJoining(ctx, &vault.Vault{
			VaultID: ids.VaultID(root.VaultID), State: vault.StateJoining, VaultHash: root.Hash(), Manifest: root,
			ReceivedAt: received, ExpiresAt: time.UnixMilli(root.ExpiresAtUnixMs).UTC(),
			CreatedAt: received, UpdatedAt: received, Membership: vault.MembershipMember,
		})
		require.True(t, inserted)

		return err
	}))

	drifted := root
	drifted.ExpiresAtUnixMs += 60_000

	for _, announced := range []artifacts.VaultManifest{root, drifted} {
		value, err := announcements.Announce(t.Context(), announced)
		require.ErrorIs(t, err, vault.ErrVaultJoining)
		require.ErrorIs(t, err, errorz.VaultImmutableMismatch)
		require.Nil(t, value)
	}

	stored, found, err := live.repo.GetByVaultID(t.Context(), ids.VaultID(root.VaultID))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, vault.StateJoining, stored.State)
	require.Equal(t, root.Hash(), stored.VaultHash)
	require.Empty(t, live.auditEvents(t))
}
