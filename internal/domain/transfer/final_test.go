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
// not seat, or that holds the account active already, and then waits for its
// predecessor.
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
	require.Equal(t, transfer.FinalActionNotYetBehind, transfer.DecideFinal(held))
}

// A refusal names its rule: a stored row of another certificate and a
// final without the node's acceptance are both refused checks, told apart;
// the two stored answers name none.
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
		transfer.FinalActionSwitch:               transfer.FinalReasonSwitch,
		transfer.FinalActionRefuseNoShare:        transfer.FinalReasonNoShare,
		transfer.FinalActionRefuseNotParticipant: transfer.FinalReasonNoSeat,
		transfer.FinalActionNotYetBehind:         transfer.FinalReasonPredecessorNotYet,
	} {
		require.Equal(t, reason, transfer.RefusalOf(action, input), "%s", action)
	}
}
