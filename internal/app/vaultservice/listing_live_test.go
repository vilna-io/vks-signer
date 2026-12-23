package vaultservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
)

// The invitation collection is the vaults in `invited` and nothing else,
// so the state filter belongs BEFORE the count and
// before the page — in the database.
//
// The hostile shape is a page boundary: one row per page, an accepted vault
// ordered first, one invited vault behind it. Filtered after the page came
// back, page 1 holds a decided vault, answers zero invitations, and reports a
// total of two — an empty invitation screen beside an outstanding decision,
// which is what a manager with one invitation among fifty would see for as
// many pages as it took to reach it.
//
//nolint:paralleltest // one throwaway database per test; the harness owns it.
func TestTheInvitedSliceIsPagedAndCountedOnItsOwnRows(t *testing.T) {
	live := newLiveVaults(t, nil, testNow)

	// Ordered by received_at ascending, so the ACCEPTED vault comes first and
	// fills page 1 of a whole-collection listing.
	accepted := seedVaultAt(t, live, uuid.MustParse("01993c3c-0000-7000-8000-000000000201"),
		testNow().Add(-2*time.Hour), vault.StateAccepted)
	invited := seedVaultAt(t, live, uuid.MustParse("01993c3c-0000-7000-8000-000000000202"),
		testNow().Add(-time.Hour), vault.StateInvited)

	page := vaultservice.Pagination{SortBy: "received_at", Limit: 1, Page: 1}

	whole, err := live.service.ListAndCount(t.Context(), vaultservice.ListDTO{Pagination: page})
	require.NoError(t, err)
	require.Len(t, whole.Items, 1)
	require.Equal(t, accepted.UUID(), whole.Items[0].VaultID,
		"the premise fails: the accepted vault does not fill page 1 of the whole collection")
	require.Equal(t, 2, whole.Total)

	invitations, err := live.service.ListAndCount(t.Context(), vaultservice.ListDTO{
		Filter:     vaultservice.Filter{States: []string{string(vault.StateInvited)}},
		Pagination: page,
	})
	require.NoError(t, err)

	require.Len(t, invitations.Items, 1, "page 1 of the invitation collection holds no invitation")
	require.Equal(t, invited.UUID(), invitations.Items[0].VaultID)
	require.Equal(t, 1, invitations.Total,
		"the invitation total counts vaults the collection does not hold")
}

// seedVaultAt writes one vault of the shared fixture under its own id and
// received instant, in the state named. An accepted row cannot be born by the
// insert — its statement carries no decision columns — so the accepted case
// walks the real two-step the manager's decision does.
func seedVaultAt(
	t *testing.T, live *liveVaults, vaultID uuid.UUID, received time.Time, state vault.State,
) ids.VaultID {
	t.Helper()

	manifest := testManifest()
	manifest.VaultID = vaultID
	require.NoError(t, manifest.Validate())

	row := fakevault.New(
		ids.VaultID(vaultID), manifest, received,
		time.UnixMilli(manifest.ExpiresAtUnixMs).UTC())

	require.NoError(t, live.manager.Do(t.Context(), func(ctx context.Context) error {
		inserted, insertErr := live.repo.Insert(ctx, row)
		if insertErr != nil {
			return insertErr
		}

		require.True(t, inserted)

		if state == vault.StateInvited {
			return nil
		}

		locked, _, lockErr := live.repo.GetLockByVaultID(ctx, row.VaultID)
		if lockErr != nil {
			return lockErr
		}

		decided := received.Add(time.Minute)
		locked.State = state
		locked.Acceptance = &vault.StoredAcceptance{
			Source:        vault.DecisionSourceManager,
			ArtifactBytes: []byte("the stored acceptance of a decided vault"),
			ArtifactHash:  "sha256:" + zeroHash(),
			DecidedAt:     decided,
		}
		locked.DecidedAt = null.From(decided)
		locked.UpdatedAt = decided

		affected, updateErr := live.repo.UpdateDecision(ctx, locked)
		if updateErr != nil {
			return updateErr
		}

		require.Equal(t, int64(1), affected)

		return nil
	}))

	return row.VaultID
}

func zeroHash() string {
	out := make([]byte, 64)
	for index := range out {
		out[index] = '0'
	}

	return string(out)
}

// A vault this node is only joining through a later version is not a vault
// it holds: the managers' vault list and its total leave it out, a filter
// naming its state finds nothing, and reading it by id is not found.
//
//nolint:paralleltest // one throwaway database per test; the harness owns it.
func TestAJoiningVaultIsNoVaultOfTheNode(t *testing.T) {
	live := newLiveVaults(t, nil, testNow)

	invited := seedVaultAt(t, live, uuid.MustParse("01993c3c-0000-7000-8000-000000000301"),
		testNow().Add(-2*time.Hour), vault.StateInvited)

	root := testManifest()
	root.VaultID = uuid.MustParse("01993c3c-0000-7000-8000-000000000302")
	require.NoError(t, root.Validate())

	joining := ids.VaultID(root.VaultID)
	received := testNow().Add(-time.Hour)

	require.NoError(t, live.manager.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := live.repo.InsertJoining(ctx, &vault.Vault{
			VaultID: joining, State: vault.StateJoining, VaultHash: root.Hash(), Manifest: root,
			ReceivedAt: received, ExpiresAt: time.UnixMilli(root.ExpiresAtUnixMs).UTC(),
			CreatedAt: received, UpdatedAt: received, Membership: vault.MembershipMember,
		})
		require.True(t, inserted)

		return err
	}))

	page := vaultservice.Pagination{SortBy: "received_at", Limit: 10, Page: 1}

	whole, err := live.service.ListAndCount(t.Context(), vaultservice.ListDTO{Pagination: page})
	require.NoError(t, err)
	require.Len(t, whole.Items, 1, "the vault list holds a vault the node is only joining")
	require.Equal(t, invited.UUID(), whole.Items[0].VaultID)
	require.Equal(t, 1, whole.Total, "the vault total counts a vault the node is only joining")

	named, err := live.service.ListAndCount(t.Context(), vaultservice.ListDTO{
		Filter:     vaultservice.Filter{States: []string{string(vault.StateJoining)}},
		Pagination: page,
	})
	require.NoError(t, err)
	require.Empty(t, named.Items)
	require.Zero(t, named.Total)

	_, err = live.service.Find(t.Context(), joining)
	require.ErrorIs(t, err, errorz.VaultNotFound, "a vault the node is only joining was read as a vault")

	never := ids.VaultID(uuid.MustParse("01993c3c-0000-7000-8000-000000000303"))

	for _, decision := range []vault.Decision{vault.DecisionAccepted, vault.DecisionRejected} {
		_, joiningErr := live.service.Decide(t.Context(), vaultservice.DecideDTO{
			VaultID: joining.UUID(), Decision: string(decision),
		})
		_, neverErr := live.service.Decide(t.Context(), vaultservice.DecideDTO{
			VaultID: never.UUID(), Decision: string(decision),
		})

		require.ErrorIs(t, joiningErr, errorz.VaultNotFound, "a manager decided on a vault the node is only joining")
		require.Equal(t, neverErr.Error(), joiningErr.Error(),
			"a decision tells a vault the node is only joining from one it never saw")
	}

	stored, found, err := live.repo.GetByVaultID(t.Context(), joining)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, vault.StateJoining, stored.State)
	require.Nil(t, stored.Acceptance)
}
