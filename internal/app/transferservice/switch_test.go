package transferservice_test

import (
	"bytes"
	"maps"
	"slices"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// switchScene is the final scene at node a, ready to switch: the account
// active at key epoch 0 under the account's key, the epoch rows of key
// epochs 0 and 1, a's pending share at key epoch 1 of the final's run, an
// accepted share at key epoch 2 of a later run, and a live change run of the
// account at key epoch 3.
func switchScene(t *testing.T) finalScene {
	t.Helper()

	scene := newFinalScene(t).activeAt(t, 0)
	scene.node.held.PublicKey = bytes.Clone(scene.publicKey)
	scene.node.held.Address = null.From(scene.address)
	scene.node.held.ActiveCertificateHash = null.From(scene.certificate.Hash())

	scene.node.epochs = map[int64]*account.Epoch{
		0: {AccountID: scene.accountID, KeyEpoch: 0, State: account.EpochStateActive},
		1: {AccountID: scene.accountID, KeyEpoch: 1, State: account.EpochStateAttested},
	}

	later := scene.node.shares[1].Clone()
	later.KeyEpoch, later.State, later.AttemptID = 2, account.MaterialStateAccepted, ids.AttemptID(uuid.New())
	scene.node.shares[2] = later

	live := storedRun(t, atKeyEpoch(scene.frame(), 3))
	require.NoError(t, live.Run(scene.now))
	scene.node.liveChange = live

	return scene
}

// switchCalls are the calls of the log the switch makes, in order: its
// locks, its writes and its events.
func switchCalls(node *store) []string {
	return slices.DeleteFunc(slices.Clone(node.calls), func(call string) bool {
		return slices.Contains([]string{"read", "unit", "sign stored", "open share"}, call)
	})
}

// A final the node holds its share and its acceptance of is switched to in
// one unit, under the locks in the node's order: the vault row, the account
// row, the live change run, the account's shares. The share is opened and
// the statement signed before the unit. The unit erases the shares below
// the key epoch before it activates the share at it, retires the epochs
// below before it activates the epoch at it, ends the live run superseded,
// moves the account onto the final, stores the final with its statement,
// closes the transactions of other key epochs and records the ended run and
// the switch, last. The share above the key epoch is kept; the answer is the
// stored statement and names the run ended.
func TestASwitchErasesBelowAndActivatesUnderTheLocks(t *testing.T) {
	t.Parallel()

	scene := switchScene(t)
	live := scene.node.liveChange

	taken := scene.take(t, scene.final)
	requireStated(t, scene.node, taken, scene.final, scene.a.id, scene.a.public)
	require.Equal(t, []ids.AttemptID{live.AttemptID}, taken.Ended)

	require.Less(t, slices.Index(scene.node.calls, "open share"), slices.Index(scene.node.calls, "unit"),
		"the share was opened inside the unit")
	require.Less(t, slices.Index(scene.node.calls, "sign stored"), slices.Index(scene.node.calls, "unit"),
		"the statement was signed inside the unit")
	require.Equal(t, []string{
		"lock vault", "lock account", "lock run", "lock shares",
		"DeleteBelow", "SetState", "RetireBelow", "UpdateState", "UpdateOutcome", "Switch", "PutFinal",
		"FailOfOtherEpochs", "FailSigningOfOtherEpochs",
		"audit ceremony_failed", "audit once account_switched",
	}, switchCalls(scene.node))

	require.Equal(t, []int64{1, 2}, slices.Sorted(maps.Keys(scene.node.shares)))
	require.Equal(t, account.MaterialStateActive, scene.node.shares[1].State)
	require.Equal(t, account.MaterialStateAccepted, scene.node.shares[2].State, "the later share was not kept")
	require.Equal(t, account.EpochStateRetired, scene.node.epochs[0].State)
	require.Equal(t, account.EpochStateActive, scene.node.epochs[1].State)

	ended := scene.node.runs[live.AttemptID]
	require.Equal(t, account.AttemptStateFailed, ended.State)
	require.Equal(t, string(account.AttemptFailureSuperseded), ended.ErrorCode.Or(""))

	held := scene.node.held
	require.Equal(t, account.StateActive, held.State)
	require.Equal(t, int64(1), held.KeyEpoch)
	require.Equal(t, scene.final.AccountManifest, held.Manifest)
	require.Equal(t, scene.final.Hash(), held.ActiveCertificateHash.Or(""))

	require.Equal(t, []recordedEvent{
		{subject: audit.AccountSubject(scene.accountID), eventType: audit.EventTypeCeremonyFailed,
			payloadHash: live.RequestHash},
		{subject: audit.AccountSubject(scene.accountID), eventType: audit.EventTypeAccountSwitched,
			payloadHash: scene.final.Hash()},
	}, scene.node.events)
}

// What the switch rests on is established before anything is written: a
// share the library reads another own public share out of than the final's
// attestation for the node's seat, a share that does not open, a share of
// another key and an account row of another key are each refused with
// nothing signed, locked or written; a custody the node cannot reach is its
// own failure, answered with nothing.
func TestASwitchIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		bend   func(t *testing.T, scene finalScene)
		reason transfer.FinalReason
	}{
		{"another own public share", func(t *testing.T, scene finalScene) {
			t.Helper()

			scene.node.opened = ownPublicShare(t)
		}, transfer.FinalReasonNoShare},
		{"a share that does not open", func(_ *testing.T, scene finalScene) {
			scene.node.openErr = mpc.ErrMaterialUnusable
		}, transfer.FinalReasonNoShare},
		{"a share of another key", func(_ *testing.T, scene finalScene) {
			scene.node.shares[1].PublicKey = []byte("another key")
		}, transfer.FinalReasonNoShare},
		{"an account of another key", func(_ *testing.T, scene finalScene) {
			scene.node.held.PublicKey = []byte("another key")
		}, transfer.FinalReasonFinalInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			scene := switchScene(t)
			tc.bend(t, scene)

			scene.refusedFor(t, scene.final, tc.reason)
			require.Empty(t, scene.node.locks(), "the refusal took locks")
			require.Equal(t, account.MaterialStateActive, scene.node.shares[0].State)
		})
	}

	unreachable := switchScene(t)
	unreachable.node.openErr = errorz.StorageFailure

	taken, err := unreachable.node.service().TakeFinal(t.Context(), unreachable.accountID, unreachable.final)
	require.ErrorIs(t, err, errorz.StorageFailure, "the custody's failure was not the node's own")
	require.Equal(t, transfer.Final{}, taken)
	require.Zero(t, unreachable.node.statements)
	require.Empty(t, unreachable.node.writes())
}

// A greater final the node switched to between the two judgements leaves
// this one stored and not applied: the judgement under the switch's locks
// stores it, and nothing of the account, its shares or its runs moves.
func TestAFinalBelowAGreaterOneSwitchedMeanwhileIsStoredNotApplied(t *testing.T) {
	t.Parallel()

	scene := switchScene(t)
	scene.node.onUnit = func() {
		scene.node.held.KeyEpoch = 2
		delete(scene.node.shares, 0)
		delete(scene.node.shares, 1)
	}

	taken := scene.take(t, scene.final)
	requireStated(t, scene.node, taken, scene.final, scene.a.id, scene.a.public)
	require.Empty(t, taken.Ended)
	require.Equal(t, []string{"PutFinal"}, scene.node.writes())
	require.Equal(t, account.AttemptStateRunning, scene.node.liveChange.State, "the live run was ended")
	require.Equal(t, int64(2), scene.node.held.KeyEpoch)
}
