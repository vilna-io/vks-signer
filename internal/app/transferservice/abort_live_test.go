package transferservice_test

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// A try ends without completing when the hub aborts it by name, when its
// manifest's window ends, or when the next try of the account and key epoch
// replaces it. An abort is only a shortcut to the same end: nothing on the
// node waits for one.

// admittedTry is a new holder world with a try of its account at key epoch
// one, the admission it came from and one answer the try stored.
type admittedTry struct {
	world

	admission    transferservice.Admission
	manifestHash string
}

func newAdmittedTry(t *testing.T) admittedTry {
	t.Helper()

	made := newHolderWorld(t)
	manifest := made.manifest(1)
	admission := manifestDoor(manifest, 0)

	requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), admission), "")
	made.live.storeAnswer(t, made.vaultID(), made.account.ID, admission.AttemptID, "seat-a")

	return admittedTry{world: made, admission: admission, manifestHash: manifest.Hash()}
}

// abort is the hub's abort that names the try exactly.
func (a admittedTry) abort() pairing.CeremonyAbort {
	return pairing.CeremonyAbort{
		AttemptID: a.admission.AttemptID, AccountID: a.account.ID, AccountManifestHash: a.manifestHash,
	}
}

// storeAnswer stores an answer for the seat of the try of the account at
// key epoch one, standing in as bytes nothing reads.
func (nd *node) storeAnswer(
	t *testing.T, vaultID ids.VaultID, accountID ids.AccountID, attemptID ids.AttemptID, seat string,
) {
	t.Helper()

	owner := postgres.NewHandle(nd.database.Pool(t, pgtest.Owner, 3))
	nd.inOwnerUnit(t, func(ctx context.Context) {
		_, _, err := postgres.NewVaultRepo(owner).GetLockByVaultID(ctx, vaultID)
		require.NoError(t, err)

		stored, err := postgres.NewTransferRepo(owner).PutAnswer(ctx, transfer.Answer{
			AccountID: accountID, KeyEpoch: 1, Seat: seat, AttemptID: attemptID,
			BackupHash: "sha256:" + hexOf("1"), Refusal: "", StoredAt: time.Now().UTC(),
			Part: transfer.Signed{Canonical: []byte("part"), IdentitySignature: bytes.Repeat([]byte{0x01}, 64)},
		})
		require.NoError(t, err)
		require.True(t, stored)
	})
}

// answered reports whether the node holds the answer an admitted try
// stored, for seat-a of the try of the account at key epoch one.
func (nd *node) answered(t *testing.T, accountID ids.AccountID) bool {
	t.Helper()

	_, found, err := postgres.NewTransferRepo(nd.worker).Answer(t.Context(), accountID, 1, "seat-a")
	require.NoError(t, err)

	return found
}

func TestAnAbortDropsTheTryItNames(t *testing.T) {
	t.Parallel()

	made := newAdmittedTry(t)
	require.True(t, made.live.answered(t, made.account.ID))

	require.NoError(t, made.live.transfers(t).Abort(t.Context(), made.abort()))

	_, found := made.live.try(t, made.account.ID, 1)
	require.False(t, found, "the try the abort named was kept")
	require.False(t, made.live.answered(t, made.account.ID), "the aborted try's answer outlived it")
}

// An abort that names the try's attempt but not its account or its
// manifest, or names an attempt the node holds no try of, is silence: the
// try and its answers stay, nothing is recorded, and the node opens no unit
// for it.
func TestAnAbortNamingAnotherAccountOrManifestChangesNothing(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		bend func(abort pairing.CeremonyAbort) pairing.CeremonyAbort
	}{
		{
			name: "another account",
			bend: func(abort pairing.CeremonyAbort) pairing.CeremonyAbort {
				abort.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))

				return abort
			},
		},
		{
			name: "another manifest",
			bend: func(abort pairing.CeremonyAbort) pairing.CeremonyAbort {
				abort.AccountManifestHash = "sha256:" + hexOf("e")

				return abort
			},
		},
		{
			name: "an attempt the node holds no try of",
			bend: func(abort pairing.CeremonyAbort) pairing.CeremonyAbort {
				abort.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))

				return abort
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			made := newAdmittedTry(t)
			seams := made.live.seams()
			manager := &countingManager{Manager: seams.manager, units: atomic.Int32{}}
			seams.manager = manager
			transfers := made.live.transfersOf(t, seams)
			before := made.live.tableCounts(t)

			require.NoError(t, transfers.Abort(t.Context(), tc.bend(made.abort())))

			require.Equal(t, before, made.live.tableCounts(t), "an abort that named another try changed a row")
			require.Zero(t, manager.units.Load(), "an abort that named another try opened a unit")

			stored, found := made.live.try(t, made.account.ID, 1)
			require.True(t, found)
			require.Equal(t, made.admission.AttemptID, stored.AttemptID)
			require.True(t, made.live.answered(t, made.account.ID))
		})
	}
}

func TestARepeatedAbortIsSilent(t *testing.T) {
	t.Parallel()

	made := newAdmittedTry(t)
	transfers := made.live.transfers(t)

	require.NoError(t, transfers.Abort(t.Context(), made.abort()))

	before := made.live.tableCounts(t)

	for range 3 {
		require.NoError(t, transfers.Abort(t.Context(), made.abort()))
	}

	require.Equal(t, before, made.live.tableCounts(t))
}

// An abort read against a try that a later try of the same account and key
// epoch replaces before the abort's unit locks the vault removes nothing:
// the unit deletes only the try the abort names exactly, and the
// replacement is another.
func TestAnAbortOfAReplacedTryLeavesItsReplacement(t *testing.T) {
	t.Parallel()

	made := newAdmittedTry(t)
	replacement := manifestDoor(made.manifest(1), 0)
	seams := made.live.seams()
	seams.vaults = &watchedLocker{VaultLocker: seams.vaults, once: sync.Once{}, before: func() {
		requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), replacement), "")
	}}

	require.NoError(t, made.live.transfersOf(t, seams).Abort(t.Context(), made.abort()))

	stored, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found, "the abort of the replaced try removed its replacement")
	require.Equal(t, replacement.AttemptID, stored.AttemptID)
}

// A try needs no abort to end: the next try of the account and key epoch
// replaces it, whatever became of the hub's deadline for it, and one that
// nothing replaces is swept with its answers once its manifest's window
// ended.
func TestATryEndsWithoutAnAbort(t *testing.T) {
	t.Parallel()

	t.Run("replaced by the next try", func(t *testing.T) {
		t.Parallel()

		made := newAdmittedTry(t)
		next := manifestDoor(made.manifest(1), 0)

		requireAnswersNothing(t, admitManifest(t, made.live.transfers(t), next), "")

		stored, found := made.live.try(t, made.account.ID, 1)
		require.True(t, found)
		require.Equal(t, next.AttemptID, stored.AttemptID)
		require.False(t, made.live.answered(t, made.account.ID))
	})

	t.Run("swept at the end of its window", func(t *testing.T) {
		t.Parallel()

		made := newAdmittedTry(t)
		stored, found := made.live.try(t, made.account.ID, 1)
		require.True(t, found)

		tries := postgres.NewTransferRepo(made.live.worker)

		swept, err := tries.ExpireSweep(t.Context(), stored.ExpiresAt.Add(-time.Millisecond), 100)
		require.NoError(t, err)
		require.Zero(t, swept, "a try was swept inside its window")

		swept, err = tries.ExpireSweep(t.Context(), stored.ExpiresAt, 100)
		require.NoError(t, err)
		require.Equal(t, int64(1), swept)

		_, found = made.live.try(t, made.account.ID, 1)
		require.False(t, found, "a try outlived its manifest's window")
		require.False(t, made.live.answered(t, made.account.ID))
	})
}
