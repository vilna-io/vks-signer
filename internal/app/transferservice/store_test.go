package transferservice_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// outcomeOf is what the run of frame produced at node a: its attestation and
// its new share, sealed and pending. The run is stored running, with its
// epoch row preparing.
func outcomeOf(t *testing.T, scene world, node *store) transfer.ChangeOutcome {
	t.Helper()

	frame := scene.frame()
	run := storedRun(t, frame)
	require.NoError(t, run.Run(scene.now))
	node.runs[run.AttemptID] = run
	node.held = scene.activeAccount(t)
	node.epochs[1] = &account.Epoch{AccountID: scene.accountID, KeyEpoch: 1, State: account.EpochStatePreparing}

	manifest := *frame.Decoded
	sealed := []byte("the new share, sealed")

	return transfer.ChangeOutcome{
		AttemptID: run.AttemptID,
		Inputs: transfer.RunInputs{
			Manifest: &manifest, Base: scene.certificate, OldVersion: scene.base, NewVersion: scene.current,
			Quorum: frame.Quorum,
		},
		Response: artifact.Response{
			Canonical:         []byte("the key attestation"),
			IdentitySignature: []byte("its signature"),
		},
		Material: &account.Material{
			AccountID: scene.accountID, KeyEpoch: 1, State: account.MaterialStatePending, AttemptID: run.AttemptID,
			PublicKey: scene.certificate.PublicKey, OwnPublicShare: []byte{0x02, 0x01},
			Suite: manifest.Suite, SealedBytes: sealed, SealedHash: artifact.Hash(sealed),
		},
	}
}

// storeWrites are the calls of the log that write a run's outcome.
func (s *store) storeWrites() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(call string) bool {
		return !slices.Contains([]string{"insert share", "UpdateOutcome", "UpdateState"}, call)
	})
}

// A run that may still store its outcome stores it under the locks, taken in
// the node's order: the pending share, the run succeeded with the
// attestation as its response, and its epoch attested.
func TestARunStoresItsShareUnderTheLocks(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	outcome := outcomeOf(t, scene, node)

	stored, err := node.service().StoreChange(t.Context(), outcome)
	require.NoError(t, err)

	require.Equal(t, []string{"lock vault", "lock account", "lock run", "lock shares"}, node.locks())
	require.Equal(t, []string{"insert share", "UpdateOutcome", "UpdateState"}, node.storeWrites())
	require.Equal(t, account.AttemptStateSucceeded, stored.State)
	require.Equal(t, outcome.Response.Encode(), stored.ResponseBytes)
	require.Equal(t, account.MaterialStatePending, node.shares[1].State)
	require.Equal(t, outcome.AttemptID, node.shares[1].AttemptID)
	require.Equal(t, account.EpochStateAttested, node.epochs[1].State)
}

// A run that ended while it ran stores nothing and is returned as it
// stands: no attestation of it is answered.
func TestNoAttestationWhenTheRunRowEndedMeanwhile(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	outcome := outcomeOf(t, scene, node)
	require.NoError(t, node.runs[outcome.AttemptID].Fail(account.AttemptFailureReplaced, scene.now))

	stored, err := node.service().StoreChange(t.Context(), outcome)
	require.NoError(t, err)

	require.Equal(t, account.AttemptStateFailed, stored.State)
	require.Equal(t, string(account.AttemptFailureReplaced), stored.ErrorCode.Val)
	require.Empty(t, stored.ResponseBytes)
	require.Empty(t, node.storeWrites())
	require.NotContains(t, node.shares, int64(1))
}

// A run whose version is not the node's current final one at the store, or
// does not seat the node there, ends version_left and stores nothing of its
// share.
func TestARunWhoseVersionWasLeftEndsVersionLeft(t *testing.T) {
	t.Parallel()

	for name, leave := range map[string]func(scene world, node *store){
		"a later version is current": func(scene world, node *store) {
			later := scene.memory.Chain[1]
			later.VaultHash, later.Sequence = "sha256:a later version", 2
			node.memory.Chain = append(slices.Clone(scene.memory.Chain), later)
			row := *scene.memory.Vault
			row.FinalSequence = 2
			node.memory.Vault = &row
			node.memory.Versions = append(slices.Clone(scene.memory.Versions), later)
		},
		"the current version seats the node no more": func(scene world, node *store) {
			node.self = identityOf(scene.c)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			scene := newWorld(t)
			node := newStore(scene)
			outcome := outcomeOf(t, scene, node)
			leave(scene, node)

			stored, err := node.service().StoreChange(t.Context(), outcome)
			require.NoError(t, err)

			require.Equal(t, account.AttemptStateFailed, stored.State)
			require.Equal(t, string(account.AttemptFailureVersionLeft), stored.ErrorCode.Val)
			require.Equal(t, []string{"UpdateOutcome"}, node.storeWrites())
			require.NotContains(t, node.shares, int64(1))
		})
	}
}

// A run whose base is not the latest final certificate at the store, or
// whose key epoch an active share reached, ends superseded and stores
// nothing of its share.
func TestARunWhoseBaseMovedEndsSuperseded(t *testing.T) {
	t.Parallel()

	for name, move := range map[string]func(scene world, node *store){
		"a later final certificate": func(scene world, node *store) {
			later := *scene.baseRow
			later.KeyEpoch, later.CertificateHash = 3, "sha256:a later certificate"
			node.certificates[3] = &later
		},
		"an active share at the run's key epoch": func(scene world, node *store) {
			active := scene.activeShare()
			active.KeyEpoch = 1
			node.shares[1] = active
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			scene := newWorld(t)
			node := newStore(scene)
			outcome := outcomeOf(t, scene, node)
			move(scene, node)

			stored, err := node.service().StoreChange(t.Context(), outcome)
			require.NoError(t, err)

			require.Equal(t, account.AttemptStateFailed, stored.State)
			require.Equal(t, string(account.AttemptFailureSuperseded), stored.ErrorCode.Val)
			require.Equal(t, []string{"UpdateOutcome"}, node.storeWrites())
		})
	}
}

// A share the insert meets at the run's key epoch is the node's records
// disagreeing with themselves: the unit fails and the run is not marked
// succeeded.
func TestAShareTheInsertMeetsFailsTheUnit(t *testing.T) {
	t.Parallel()

	scene := newWorld(t)
	node := newStore(scene)
	outcome := outcomeOf(t, scene, node)
	node.shares[1] = &account.Material{AccountID: scene.accountID, KeyEpoch: 1, State: account.MaterialStatePending,
		AttemptID: ids.AttemptID(uuid.New())}

	_, err := node.service().StoreChange(t.Context(), outcome)
	require.Error(t, err)

	require.Equal(t, []string{"insert share"}, node.storeWrites())
	require.Equal(t, account.AttemptStateRunning, node.runs[outcome.AttemptID].State)
}
