package vault_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// A later version the node does not decide is judged on everything the node
// remembers, not only against the version it follows: one that seats a
// former participant of the chain again passes the library's successor
// conditions against its predecessor and is still refused, and so is one
// seating a holder the node holds as removed by a version off its chain.
func TestCheckLaterVersionRefusesAFormerParticipantSeatedAgain(t *testing.T) {
	t.Parallel()

	who := newCast(t)

	ver0 := who.first(t, twoOfThree(), holderA, holderB, holderC)
	seatA, seatC := seatOf(t, ver0, holderA), seatOf(t, ver0, holderC)
	ver1 := valid(t, ver0, seats{seatC: who.member(newcomerD)})
	memory := chainMemory(ver0, ver1)

	cReturns := valid(t, ver1, seats{seatC: who.member(holderC)})
	require.NoError(t, artifacts.CheckSuccessor(ver1, cReturns), "the case must pass the predecessor check alone")
	require.Equal(t, vault.ReasonHolderNotFresh, vault.CheckLaterVersion(memory, cReturns).Reason)

	removedOffChain := memory
	removedOffChain.Removed = append(removedOffChain.Removed, vault.RemovedParticipant{
		SignerID:              ids.SignerID(signer(newcomerE)),
		IdentityFingerprint:   who.member(newcomerE).IdentityKeyFingerprint,
		EncryptionFingerprint: who.member(newcomerE).EncryptionKeyFingerprint,
		RemovedByVaultHash:    hashOf("a version off the chain"),
	})
	seatsE := valid(t, ver1, seats{seatA: who.member(newcomerE)})
	require.Equal(t, vault.ReasonHolderNotFresh, vault.CheckLaterVersion(removedOffChain, seatsE).Reason)

	fresh := valid(t, ver1, seats{seatA: who.member(newcomerF)})
	require.Equal(t, vault.OutcomeConsidered, vault.CheckLaterVersion(memory, fresh).Outcome)
	offEarlier := valid(t, ver0, seats{seatA: who.member(newcomerF)})
	require.Equal(t, vault.ReasonForkBelow, vault.CheckLaterVersion(memory, offEarlier).Reason,
		"a version off an earlier chain version is not the next one")
}

// A removal offer is something the managers decide, so the gates that keep
// the node from deciding anything in a vault apply to it, before the rules
// about the version: a restore mark and a recorded conflict refuse it. A
// version every participant accepted is final whatever those gates say.
func TestARemovalOfferPassesTheGatesOfADecision(t *testing.T) {
	t.Parallel()

	who := newCast(t)

	ver0 := who.first(t, twoOfThree(), holderA, holderB, holderC)
	seatA := seatOf(t, ver0, holderA)
	removesA := valid(t, ver0, seats{seatA: who.member(newcomerD)})

	plain := chainMemory(ver0)
	require.Equal(t, vault.OutcomeConsidered, vault.ConsiderRemovalOffer(plain, removesA).Outcome)

	restored := chainMemory(ver0)
	restored.Vault.RestoredFromBackup = true

	conflicted := chainMemory(ver0)
	conflicted.Conflicts = []vault.Conflict{{OwnVaultHash: hashOf("own"), ConflictingVaultHash: hashOf("other")}}

	for _, gated := range []struct {
		reason vault.Reason
		memory vault.Memory
	}{
		{reason: vault.ReasonRestoredFromBackup, memory: restored},
		{reason: vault.ReasonConflictRecorded, memory: conflicted},
	} {
		reason, memory := gated.reason, gated.memory
		require.Equal(t, reason, vault.ConsiderRemovalOffer(memory, removesA).Reason)
		require.Equal(t, vault.OutcomeConsidered, vault.CheckLaterVersion(memory, removesA).Outcome,
			"%s kept a version every participant accepted from becoming final", reason)
	}

	replaced := chainMemory(ver0)
	replaced.Vault.Membership = vault.MembershipReplaced
	require.Equal(t, vault.ReasonMembershipReplaced, vault.ConsiderRemovalOffer(replaced, removesA).Reason)
}
