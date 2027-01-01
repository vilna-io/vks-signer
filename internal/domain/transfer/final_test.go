package transfer_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

const (
	finalHash = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	otherHash = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// switchable is a final at key epoch 2 the node would switch to: it
// continues the active state at key epoch 1, whose final the node stores,
// with the node's accepted share and its own acceptance.
func switchable() transfer.FinalInput {
	active, share := uint64(1), account.MaterialStateAccepted

	return transfer.FinalInput{
		KeyEpoch: 2, StoredHash: nil, StoredFinal: false, Hash: finalHash, Active: &active,
		SeatsSelf: true, SeatedNow: true, Share: &share, ShareMatches: true, OwnAcceptance: true,
		Predecessor: true,
	}
}

// Each action, in the order the rules decide, from the one input each case
// bends.
func TestDecideFinalTakesTheFirstRuleThatApplies(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		bend func(input *transfer.FinalInput)
		want transfer.FinalAction
	}{
		{"the same final stored is repeated", func(input *transfer.FinalInput) {
			input.StoredHash, input.StoredFinal = new(finalHash), true
		}, transfer.FinalActionRepeat},
		{"another certificate stored at the key epoch is refused", func(input *transfer.FinalInput) {
			input.StoredHash, input.StoredFinal = new(otherHash), true
		}, transfer.FinalActionRefuseCheck},
		{"another certificate accepted at the key epoch is refused", func(input *transfer.FinalInput) {
			input.StoredHash = new(otherHash)
		}, transfer.FinalActionRefuseCheck},
		{"a base a holder new to the account receives is stored", func(input *transfer.FinalInput) {
			input.SeatsSelf, input.Active, input.Predecessor, input.Share = false, nil, false, nil
		}, transfer.FinalActionStore},
		{"a final without its predecessor waits for it", func(input *transfer.FinalInput) {
			input.Predecessor = false
		}, transfer.FinalActionNotYetBehind},
		{"a final at the active key epoch is stored", func(input *transfer.FinalInput) {
			input.Active = new(uint64(2))
		}, transfer.FinalActionStore},
		{"a final below the active key epoch is stored", func(input *transfer.FinalInput) {
			input.Active = new(uint64(5))
		}, transfer.FinalActionStore},
		{"a final that does not seat a removed node is refused", func(input *transfer.FinalInput) {
			input.SeatsSelf, input.SeatedNow = false, false
		}, transfer.FinalActionRefuseNotParticipant},
		{"a final the node holds no share of is refused", func(input *transfer.FinalInput) {
			input.Share = nil
		}, transfer.FinalActionRefuseNoShare},
		{"a final of a quarantined share is refused", func(input *transfer.FinalInput) {
			input.Share = new(account.MaterialStateQuarantined)
		}, transfer.FinalActionRefuseNoShare},
		{"a final of another share is refused", func(input *transfer.FinalInput) {
			input.ShareMatches = false
		}, transfer.FinalActionRefuseNoShare},
		{"a final without the node's acceptance is refused", func(input *transfer.FinalInput) {
			input.OwnAcceptance = false
		}, transfer.FinalActionRefuseCheck},
		{"a final of a pending share with the node's acceptance is switched to", func(input *transfer.FinalInput) {
			input.Share = new(account.MaterialStatePending)
		}, transfer.FinalActionSwitch},
		{"an acceptance stored of the same certificate goes on", func(input *transfer.FinalInput) {
			input.StoredHash = new(finalHash)
		}, transfer.FinalActionSwitch},
		{"everything held is switched to", func(*transfer.FinalInput) {}, transfer.FinalActionSwitch},
	} {
		input := switchable()
		tc.bend(&input)

		require.Equal(t, tc.want, transfer.DecideFinal(input), tc.name)
	}
}

// A base is stored before the predecessor rule is asked, at any key epoch;
// the same final is not a base to a node its vault's current version does
// not seat, which waits for its predecessor, nor to a node that holds the
// account active already, which the final's version does not seat.
func TestABaseIsStoredBeforeThePredecessorRule(t *testing.T) {
	t.Parallel()

	base := transfer.FinalInput{
		KeyEpoch: 3, Hash: finalHash, Active: nil, SeatsSelf: false, SeatedNow: true, Predecessor: false,
	}
	require.Equal(t, transfer.FinalActionStore, transfer.DecideFinal(base))

	notSeated := base
	notSeated.SeatedNow = false
	require.Equal(t, transfer.FinalActionNotYetBehind, transfer.DecideFinal(notSeated))

	held := base
	held.Active = new(uint64(1))
	require.Equal(t, transfer.FinalActionRefuseNotParticipant, transfer.DecideFinal(held))
}

// A holder raised from an older copy of its database, two or more key epochs
// behind, holds no share of a final that seats it: it is refused no_share
// before the predecessor rule, which it would otherwise wait on for ever. A
// holder that does hold a share it could switch to still waits for the
// predecessor, and so does a final at or below the active key epoch.
func TestAHolderWithoutAShareIsRefusedBeforeThePredecessorRule(t *testing.T) {
	t.Parallel()

	behind := switchable()
	behind.Active, behind.Predecessor, behind.Share, behind.ShareMatches = new(uint64(0)), false, nil, false
	require.Equal(t, transfer.FinalActionRefuseNoShare, transfer.DecideFinal(behind))

	other := switchable()
	other.Active, other.Predecessor, other.ShareMatches = new(uint64(0)), false, false
	require.Equal(t, transfer.FinalActionRefuseNoShare, transfer.DecideFinal(other))

	quarantined := behind
	quarantined.Share, quarantined.ShareMatches = new(account.MaterialStateQuarantined), true
	require.Equal(t, transfer.FinalActionRefuseNoShare, transfer.DecideFinal(quarantined))

	holds := switchable()
	holds.Active, holds.Predecessor = new(uint64(0)), false
	require.Equal(t, transfer.FinalActionNotYetBehind, transfer.DecideFinal(holds))

	below := behind
	below.Active = new(uint64(2))
	require.Equal(t, transfer.FinalActionNotYetBehind, transfer.DecideFinal(below))
}

// A node a later version removed holds no seat in a final above its active
// key epoch: it is refused not_participant one or two key epochs above, with
// or without the predecessor stored, and never waits for the predecessor.
func TestARemovedNodeIsRefusedBeforeThePredecessorRule(t *testing.T) {
	t.Parallel()

	for _, keyEpoch := range []uint64{1, 2} {
		for _, predecessor := range []bool{false, true} {
			removed := switchable()
			removed.KeyEpoch, removed.Active, removed.Predecessor = keyEpoch, new(uint64(0)), predecessor
			removed.SeatsSelf, removed.SeatedNow, removed.Share, removed.ShareMatches = false, false, nil, false

			require.Equal(t, transfer.FinalActionRefuseNotParticipant, transfer.DecideFinal(removed),
				"key epoch %d, predecessor stored %v", keyEpoch, predecessor)
		}
	}
}

// A refusal names its rule: a stored row of another certificate and a
// final without the node's acceptance are both refused checks, told apart;
// the three actions answered with a stored statement name none.
func TestARefusedFinalNamesItsRule(t *testing.T) {
	t.Parallel()

	input := switchable()
	require.Equal(t, transfer.FinalReasonNotAccepted, transfer.RefusalOf(transfer.FinalActionRefuseCheck, input))

	input.StoredHash = new(otherHash)
	require.Equal(t, transfer.FinalReasonStoredOther, transfer.RefusalOf(transfer.FinalActionRefuseCheck, input))

	//nolint:exhaustive // refuse_check is asked above, once for each of its two rules.
	for action, reason := range map[transfer.FinalAction]transfer.FinalReason{
		transfer.FinalActionRepeat:               "",
		transfer.FinalActionStore:                "",
		transfer.FinalActionSwitch:               "",
		transfer.FinalActionRefuseNoShare:        transfer.FinalReasonNoShare,
		transfer.FinalActionRefuseNotParticipant: transfer.FinalReasonNoSeat,
		transfer.FinalActionNotYetBehind:         transfer.FinalReasonPredecessorNotYet,
	} {
		require.Equal(t, reason, transfer.RefusalOf(action, input), "%s", action)
	}
}

// holding is a model of one node's rows of an account that a final reads
// and the switch writes: the finals it stores, by key epoch, the state of
// its share at each key epoch, and the account's active key epoch. take
// applies a final as the node does: DecideFinal on what the rows hold, then
// the writes of the action it decided, the switch's being the final stored,
// every share below its key epoch erased, its own share active and the
// account on its key epoch.
type holding struct {
	finals map[uint64]string
	shares map[uint64]account.MaterialState
	active uint64
}

// modelFinal is a final of the model: its key epoch, its hash and the hash
// of the final it continues.
type modelFinal struct {
	keyEpoch uint64
	hash     string
	previous string
}

func (h *holding) take(final modelFinal) transfer.FinalAction {
	input := transfer.FinalInput{
		KeyEpoch: final.keyEpoch, Hash: final.hash, Active: new(h.active), SeatsSelf: true, SeatedNow: true,
		OwnAcceptance: true,
	}

	if stored, found := h.finals[final.keyEpoch]; found {
		input.StoredHash, input.StoredFinal = new(stored), true
	}

	if state, found := h.shares[final.keyEpoch]; found {
		input.Share, input.ShareMatches = new(state), true
	}

	for _, stored := range h.finals {
		input.Predecessor = input.Predecessor || stored == final.previous
	}

	action := transfer.DecideFinal(input)

	//nolint:exhaustive // the model writes only for the two actions that write.
	switch action {
	case transfer.FinalActionStore:
		h.finals[final.keyEpoch] = final.hash
	case transfer.FinalActionSwitch:
		h.finals[final.keyEpoch] = final.hash

		for keyEpoch := range h.shares {
			if keyEpoch < final.keyEpoch {
				delete(h.shares, keyEpoch)
			}
		}

		h.shares[final.keyEpoch] = account.MaterialStateActive
		h.active = final.keyEpoch
	default:
		// Every other action writes nothing.
	}

	return action
}

// Two final certificates of one account, each with a share the node
// accepted, end on the greater key epoch with the same rows in either order
// of delivery: the share at the greater key epoch active and no other, and
// both finals stored. When both continue the state at key epoch 0, the
// lesser one delivered last is stored and not applied; when the greater
// continues the lesser, it waits for it and is switched to once delivered
// again.
func TestTwoFinalCertificatesConvergeInEitherOrder(t *testing.T) {
	t.Parallel()

	const (
		hash0 = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
		hash1 = finalHash
		hash2 = otherHash
	)

	for _, tc := range []struct {
		name    string
		second  modelFinal
		order   []uint64
		actions []transfer.FinalAction
	}{
		{"both continue key epoch 0, lesser first", modelFinal{2, hash2, hash0}, []uint64{1, 2},
			[]transfer.FinalAction{transfer.FinalActionSwitch, transfer.FinalActionSwitch}},
		{"both continue key epoch 0, greater first", modelFinal{2, hash2, hash0}, []uint64{2, 1},
			[]transfer.FinalAction{transfer.FinalActionSwitch, transfer.FinalActionStore}},
		{"the greater continues the lesser, lesser first", modelFinal{2, hash2, hash1}, []uint64{1, 2},
			[]transfer.FinalAction{transfer.FinalActionSwitch, transfer.FinalActionSwitch}},
		{"the greater continues the lesser, greater first and again", modelFinal{2, hash2, hash1},
			[]uint64{2, 1, 2}, []transfer.FinalAction{
				transfer.FinalActionNotYetBehind, transfer.FinalActionSwitch, transfer.FinalActionSwitch,
			}},
	} {
		finals := map[uint64]modelFinal{1: {1, hash1, hash0}, 2: tc.second}
		node := &holding{
			finals: map[uint64]string{0: hash0},
			shares: map[uint64]account.MaterialState{
				0: account.MaterialStateActive, 1: account.MaterialStateAccepted, 2: account.MaterialStateAccepted,
			},
			active: 0,
		}

		actions := make([]transfer.FinalAction, 0, len(tc.order))
		for _, keyEpoch := range tc.order {
			actions = append(actions, node.take(finals[keyEpoch]))
		}

		require.Equal(t, tc.actions, actions, tc.name)
		require.Equal(t, uint64(2), node.active, tc.name)
		require.Equal(t, map[uint64]account.MaterialState{2: account.MaterialStateActive}, node.shares, tc.name)
		require.Equal(t, map[uint64]string{0: hash0, 1: hash1, 2: hash2}, node.finals, tc.name)
	}
}
