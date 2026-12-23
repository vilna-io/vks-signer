package vaultservice_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// The node's own rules run on every later version it lets change its state,
// whether its managers decide it or every participant already accepted it.

// conflicted is a member vault whose chain reached next, with a conflict
// recorded against next by a sibling every participant accepted.
func (l *chainLive) conflicted(t *testing.T) (memberVault, artifacts.VaultManifest) {
	t.Helper()

	vlt := l.memberVault(t)
	next, _ := l.nextOf(t, vlt)
	l.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, l.acceptedByAll(t, next)...)

	sibling := successor(t, vlt.first, l.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.b.id: l.holder(t)})
	handled := l.notify(t, sibling, pairing.NoticeOutcomeAcceptedByAll, l.acceptedByAll(t, sibling)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeConflictRecorded}, changesOf(handled))

	return vlt, next
}

// A version offered as removing this node is stored only when it passes the
// node's rules for a removal offer: one seating a former participant again,
// one in a vault marked restored from a backup and one in a vault with a
// recorded conflict are refused with the rule's reason and store nothing.
func TestARemovalOfferBreakingTheNodesRulesIsNotStored(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, live *chainLive) artifacts.VaultManifest{
		vault.ReasonHolderNotFresh.String(): func(t *testing.T, live *chainLive) artifacts.VaultManifest {
			t.Helper()

			vlt := live.memberVault(t)
			next, _ := live.nextOf(t, vlt)
			live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)

			// c gave its seat up in next; the offer seats c again in place
			// of this node.
			return successor(t, next, live.now, map[uuid.UUID]chainHolder{vlt.a.id: vlt.c})
		},
		vault.ReasonRestoredFromBackup.String(): func(t *testing.T, live *chainLive) artifacts.VaultManifest {
			t.Helper()

			vlt := live.memberVault(t)
			live.markRestored(t, vlt.vaultID)

			return successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
		},
		vault.ReasonConflictRecorded.String(): func(t *testing.T, live *chainLive) artifacts.VaultManifest {
			t.Helper()

			vlt, next := live.conflicted(t)

			return successor(t, next, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
		},
	}

	for reason, build := range cases {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			offer := build(t, live)

			live.requireNothingChanged(t, refusedFor(vault.Reason(reason)), offer, pairing.NoticeOutcomeProposed)
			require.Empty(t, live.status(t, offer.Hash()), "the offer was stored")
		})
	}
}

// The managers' confirmation of a removal judges the offer again on the
// node's rules, under the vault lock: an offer stored before a conflict was
// recorded in the vault can no longer be confirmed, and nothing is written.
func TestARemovalConfirmationIsJudgedAgainOnTheNodesRules(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)

	offer := successor(t, next, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	require.Equal(t, vault.HandledAs(vault.HandlingRemovalOfferStored),
		live.notify(t, offer, pairing.NoticeOutcomeProposed))

	sibling := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.notify(t, sibling, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, sibling)...)
	require.Len(t, live.memory(t, vlt.vaultID).Conflicts, 1)

	live.requireRemovalRefused(t, vault.RemovalRefusalWithdrawn, confirmBy(t, decisions, vlt.vaultID, offer.Hash()))
}

// A version every participant accepted that removes this node and seats a
// former participant of the chain again is refused whole, whether it comes
// in a notice or at the end of the vault's lineage: the chain stays where it
// was and the node keeps its seat, in both deliveries alike.
func TestAFinalVersionSeatingAFormerParticipantEndsTheSameByNoticeOrLineage(t *testing.T) {
	t.Parallel()

	type delivery func(t *testing.T, live *chainLive, vlt memberVault, next, returning artifacts.VaultManifest) vault.Handled

	deliveries := map[string]delivery{
		"notice": func(t *testing.T, live *chainLive, _ memberVault, _, returning artifacts.VaultManifest) vault.Handled {
			t.Helper()

			return live.notify(t, returning, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, returning)...)
		},
		"lineage": func(t *testing.T, live *chainLive, vlt memberVault, next, returning artifacts.VaultManifest) vault.Handled {
			t.Helper()

			return live.sendLineage(t, vlt.vaultID,
				rootEntry(vlt.first), live.entry(t, next), live.entry(t, returning))
		},
	}

	for name, deliver := range deliveries {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			vlt := live.memberVault(t)
			next, _ := live.nextOf(t, vlt)
			live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)

			returning := successor(t, next, live.now, map[uuid.UUID]chainHolder{vlt.a.id: vlt.c})
			require.NoError(
				t,
				artifacts.CheckSuccessor(next, returning),
				"the case must pass the predecessor check alone",
			)

			before := live.snapshot(t)
			handled := deliver(t, live, vlt, next, returning)

			require.Equal(t, vault.HandlingDropped, handled.Handling)
			require.False(t, handled.Replaced)
			require.Equal(t, before, live.snapshot(t), "the refused version wrote something")
			require.Equal(t, map[uint64]string{1: next.Hash()}, live.finals(t, vlt.vaultID))
			require.Equal(t, vault.MembershipMember, live.vault(t, vlt.vaultID).Membership)
		})
	}
}

func refusedFor(reason vault.Reason) vault.Handled {
	handled := vault.HandledAs(vault.HandlingRefused)
	handled.Reason = reason

	return handled
}
