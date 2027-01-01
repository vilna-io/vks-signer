package transferservice_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/worldtest"
)

// The unit that stores a run's outcome, over real storage as the signer
// worker's login: the locks it takes, the rows it writes or leaves, and the
// events it appends to the chain.

// chainEvent is one event of the chain as the storage holds it.
type chainEvent struct {
	eventType   string
	payloadHash string
}

// accountEvents are the events of the account on the chain, in order.
func (n *liveNode) accountEvents(t *testing.T, accountID ids.AccountID) []chainEvent {
	t.Helper()

	rows, err := n.fixtures.Query(t.Context(),
		`SELECT event_type, event_payload_hash FROM audit_events WHERE account_id = $1 ORDER BY sequence`,
		accountID.UUID())
	require.NoError(t, err)

	defer rows.Close()

	var events []chainEvent

	for rows.Next() {
		var event chainEvent
		require.NoError(t, rows.Scan(&event.eventType, &event.payloadHash))
		events = append(events, event)
	}

	require.NoError(t, rows.Err())

	return events
}

// runningOutcome admits a change of the account at key epoch 1 at the
// stayer, moves its run to running as the worker does before the native
// work, and is what the run produced: an attestation and a pending share.
// The share's bytes stand for a sealed share; nothing here opens them.
func runningOutcome(t *testing.T, live liveWorld, node *liveNode) transfer.ChangeOutcome {
	t.Helper()

	admitted := node.admit(t, live.changeOf(live.account, live.second, 1))
	require.True(t, admitted.Decision.Admitted())
	node.exec(t, `UPDATE ceremony_attempts SET state = 'running', started_at = now() WHERE attempt_id = $1`,
		admitted.Run.AttemptID.UUID())

	sealed := []byte("the new share, sealed")

	return transfer.ChangeOutcome{
		AttemptID: admitted.Run.AttemptID,
		Inputs:    *admitted.Inputs,
		Response: artifact.Response{
			Canonical:         []byte("the key attestation"),
			IdentitySignature: []byte("its signature"),
		},
		Material: &account.Material{
			AccountID: admitted.Run.AccountID, KeyEpoch: 1, State: account.MaterialStatePending,
			AttemptID: admitted.Run.AttemptID, PublicKey: live.account.PublicKey, OwnPublicShare: []byte{0x02, 0x01},
			Suite: live.account.AccountManifest.Suite, SealedBytes: sealed, SealedHash: artifact.Hash(sealed),
			CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		},
	}
}

// pendingAt counts the account's pending shares at keyEpoch.
func (n *liveNode) pendingAt(t *testing.T, accountID ids.AccountID, keyEpoch int64) int {
	t.Helper()

	return n.count(t, `SELECT count(*) FROM key_material WHERE account_id = $1 AND key_epoch = $2
		AND state = 'pending'`, accountID.UUID(), keyEpoch)
}

// A stored outcome is the pending share, the run succeeded with its
// response and the epoch attested, recorded on the chain under the account
// after the run's start, in a key generation's order: material_persisted
// with the sealed hash, then key_attestation_emitted with the response's.
func TestAStoredChangeIsRecordedOnTheChain(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := stayer(t, live, nil)
	accountID := ids.AccountID(live.account.AccountID)
	outcome := runningOutcome(t, live, node)

	stored, err := node.service.StoreChange(t.Context(), outcome)
	require.NoError(t, err)

	require.Equal(t, account.AttemptStateSucceeded, stored.State)
	require.Equal(t, 1, node.pendingAt(t, accountID, 1))
	require.Equal(t, account.EpochStateAttested, node.epochState(t, accountID, 1))
	require.Equal(t, []chainEvent{
		{eventType: "ceremony_started", payloadHash: node.run(t, outcome.AttemptID).RequestHash},
		{eventType: "material_persisted", payloadHash: outcome.Material.SealedHash},
		{eventType: "key_attestation_emitted", payloadHash: artifact.Hash(outcome.Response.Encode())},
	}, node.accountEvents(t, accountID))
}

// Each refusal of the unit under its locks stores nothing of the share: a run
// ended meanwhile is left as it is and recorded no further; a version the
// node left, a base a later final certificate replaced and an active share at
// the run's key epoch end the run with their failure, recorded
// ceremony_failed.
func TestTheStoreRefusesOnTheNodesRecords(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		move    func(t *testing.T, live liveWorld, node *liveNode, outcome transfer.ChangeOutcome)
		state   account.AttemptState
		failure account.AttemptFailure
	}{
		"the run ended meanwhile": {
			move: func(t *testing.T, _ liveWorld, node *liveNode, outcome transfer.ChangeOutcome) {
				t.Helper()
				node.exec(t, `UPDATE ceremony_attempts SET state = 'failed', error_code = 'replaced', ended_at = now()
					WHERE attempt_id = $1`, outcome.AttemptID.UUID())
			},
			state: account.AttemptStateFailed, failure: account.AttemptFailureReplaced,
		},
		"the node left the version": {
			move: func(t *testing.T, live liveWorld, node *liveNode, _ transfer.ChangeOutcome) {
				t.Helper()
				worldtest.StoreFinalSuccessor(t, node.database, live.a, live.third)
			},
			state: account.AttemptStateFailed, failure: account.AttemptFailureVersionLeft,
		},
		"a later final certificate replaced the base": {
			move: func(t *testing.T, live liveWorld, node *liveNode, _ transfer.ChangeOutcome) {
				t.Helper()

				later := *live.account
				later.KeyEpoch = 2
				node.storeFinal(t, &later)
			},
			state: account.AttemptStateFailed, failure: account.AttemptFailureSuperseded,
		},
		"an active share at the run's key epoch": {
			move: func(t *testing.T, live liveWorld, node *liveNode, _ transfer.ChangeOutcome) {
				t.Helper()
				node.exec(t, `UPDATE key_material SET state = 'accepted' WHERE account_id = $1 AND key_epoch = 0`,
					live.account.AccountID)
				node.exec(t, `INSERT INTO key_material (account_id, key_epoch, state, attempt_id, sealed_bytes,
					sealed_hash, public_key, own_public_share, suite, created_at, updated_at)
					SELECT account_id, 1, 'active', attempt_id, sealed_bytes, sealed_hash, public_key,
					own_public_share, suite, now(), now() FROM key_material WHERE account_id = $1 AND key_epoch = 0`,
					live.account.AccountID)
			},
			state: account.AttemptStateFailed, failure: account.AttemptFailureSuperseded,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newLiveWorld(t)
			node := stayer(t, live, nil)
			accountID := ids.AccountID(live.account.AccountID)
			outcome := runningOutcome(t, live, node)
			tc.move(t, live, node, outcome)
			before := node.accountEvents(t, accountID)

			stored, err := node.service.StoreChange(t.Context(), outcome)
			require.NoError(t, err)

			require.Equal(t, tc.state, stored.State)
			require.Equal(t, string(tc.failure), stored.ErrorCode.Val)
			require.Equal(t, tc.state, node.run(t, outcome.AttemptID).State)
			require.Zero(t, node.pendingAt(t, accountID, 1), "a refused run stored its share")
			require.Zero(t, node.count(t, `SELECT count(*) FROM key_material WHERE sealed_hash = $1`,
				outcome.Material.SealedHash))

			recorded := node.accountEvents(t, accountID)[len(before):]
			if tc.failure == account.AttemptFailureReplaced {
				require.Empty(t, recorded, "a run ended meanwhile was recorded again")

				return
			}

			require.Equal(t, []chainEvent{{eventType: "ceremony_failed", payloadHash: stored.RequestHash}}, recorded)
		})
	}
}

// An outcome whose insert meets a pending share at the run's key epoch fails
// the unit as a storage failure: the whole unit rolls back, so the run stays
// running and nothing is recorded.
func TestAStoreThatMeetsAShareRollsBack(t *testing.T) {
	t.Parallel()

	live := newLiveWorld(t)
	node := stayer(t, live, nil)
	accountID := ids.AccountID(live.account.AccountID)
	outcome := runningOutcome(t, live, node)
	node.exec(t, `INSERT INTO key_material (account_id, key_epoch, state, attempt_id, sealed_bytes, sealed_hash,
		public_key, own_public_share, suite, created_at, updated_at)
		SELECT account_id, 1, 'pending', attempt_id, sealed_bytes, sealed_hash, public_key, own_public_share, suite,
		now(), now() FROM key_material WHERE account_id = $1 AND key_epoch = 0`, live.account.AccountID)
	before := node.accountEvents(t, accountID)

	_, err := node.service.StoreChange(t.Context(), outcome)
	require.ErrorIs(t, err, errorz.StorageFailure)

	require.Equal(t, account.AttemptStateRunning, node.run(t, outcome.AttemptID).State)
	require.Equal(t, 1, node.pendingAt(t, accountID, 1))
	require.Zero(t, node.count(t, `SELECT count(*) FROM key_material WHERE sealed_hash = $1`,
		outcome.Material.SealedHash))
	require.Equal(t, before, node.accountEvents(t, accountID))
}
