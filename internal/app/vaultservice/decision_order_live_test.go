package vaultservice_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The managers' four decisions refuse in one order: the node's seat first,
// then the restore mark. In a vault this node gave up its seat in and that is
// marked restored as well, each answers what it answers for a vault the node
// only left -- a revocation with its own word for it -- and nothing is signed.
func TestEveryDecisionRefusesALeftVaultBeforeItsRestoreMark(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	vlt := live.gaveUpSeat(t)
	invitation := live.invited(t,
		successor(t, vlt.first, live.now.Add(time.Second), map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)}))
	live.markRestored(t, vlt.vaultID)

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationWithdrawn, func() error {
		_, err := decisions.reject(t.Context(), invitation.InvitationID)

		return err
	})

	before, signed := live.snapshot(t), decisions.identity.calls()
	_, err := decisions.revoke(t.Context(), invitation.InvitationID, true)
	requireRevocationRefusal(t, err, vault.RevocationRefusalWithdrawn)
	require.Equal(t, signed, decisions.identity.calls(), "a refused revocation was signed")
	require.Equal(t, before, live.snapshot(t), "a refused revocation wrote something")

	live.requireRemovalRefused(t, vault.RemovalRefusalNotCurrent,
		confirmBy(t, decisions, vlt.vaultID, invitation.VaultHash))
}

// In a vault with a recorded conflict the node follows no later version, and
// the managers' list shows a stored invitation there as withdrawn: rejecting
// it is refused as withdrawn and signs nothing, as accepting it is.
func TestAVersionInAVaultWithARecordedConflictIsWithdrawnForEveryDecision(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	vlt, next := live.conflicted(t)
	invitation := live.invited(t,
		successor(t, next, live.now.Add(time.Second), map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)}))

	require.Equal(t, string(vault.ShownStateWithdrawn), decisions.invitation(t, invitation.InvitationID).State)

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationWithdrawn, func() error {
		_, err := decisions.reject(t.Context(), invitation.InvitationID)

		return err
	})

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationWithdrawn, func() error {
		_, err := decisions.accept(t.Context(), invitation.InvitationID, nil)

		return err
	})
}
