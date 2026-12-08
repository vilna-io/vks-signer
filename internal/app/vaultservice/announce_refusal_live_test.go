package vaultservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
)

// A manifest announced under a vault id the signer already holds with other
// bytes is refused with the code the announcement worker answers as a terminal
// conflict. Its hash is new, so the hash lookup in front of the insert finds
// nothing and the refusal is made after the insert matched nothing.
func TestAVaultIdentityReusedForOtherBytesIsRefusedAsAMismatch(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	announcements := live.service.announcements
	manifest := live.manifest()

	_, err := announcements.Announce(t.Context(), manifest)
	require.NoError(t, err)

	drifted := manifest
	drifted.ExpiresAtUnixMs += 60_000

	_, err = announcements.Announce(t.Context(), drifted)

	require.ErrorIs(t, err, errorz.VaultImmutableMismatch)
	require.Len(t, live.auditEvents(t), 1, "the refusal wrote a reception event")
}

// blindToTheHashOnce hides the stored vault from the first lookup by hash,
// which is what a row that commits between that lookup and the insert looks
// like to the announcement: the read found nothing, the insert finds a row.
type blindToTheHashOnce struct {
	*postgres.VaultRepo

	served bool
}

func (r *blindToTheHashOnce) GetByVaultHash(ctx context.Context, hash string) (*vault.Vault, bool, error) {
	if !r.served {
		r.served = true

		return nil, false, nil
	}

	return r.VaultRepo.GetByVaultHash(ctx, hash)
}

// The hash of an announced manifest is held by a different vault: another
// manifest was stored under it between the lookup and the insert. The two rows
// cannot both stand, and the announcement is refused the same way an id reuse
// is.
func TestAVaultHashTakenByAnotherManifestAtTheInsertIsRefusedAsAMismatch(t *testing.T) {
	t.Parallel()

	live := newLiveVaults(t, nil, testNow)
	manifest := live.manifest()

	other := testManifest()
	other.VaultID = uuid.Must(uuid.NewV7())
	row := fakevault.New(ids.VaultID(other.VaultID), other, testNow(), time.UnixMilli(other.ExpiresAtUnixMs).UTC())
	row.VaultHash = manifest.Hash()

	require.NoError(t, live.manager.Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := live.repo.Insert(ctx, row)

		return insertErr
	}))

	announcements := vaultservice.NewAnnouncements(
		live.manager, &blindToTheHashOnce{VaultRepo: live.repo}, live.audit, live.identity, testNow)

	_, err := announcements.Announce(t.Context(), manifest)

	require.ErrorIs(t, err, errorz.VaultImmutableMismatch)
	require.Empty(t, live.auditEvents(t), "the refusal wrote a reception event")
	require.Equal(t, manifest.Hash(), live.read(t, row.VaultID).VaultHash, "the stored vault was changed")
}
