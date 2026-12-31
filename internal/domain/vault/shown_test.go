package vault_test

import (
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// shownCast is a vault held by A, B and C, any two of them signing, and two
// proposals on its first version: one that gives C's seat to D and one that
// gives B's seat to E.
type shownCast struct {
	first, toD, toE artifacts.VaultManifest
}

func newShownCast(t *testing.T) shownCast {
	t.Helper()

	who := newCast(t)
	first := who.first(t, threshold(2, holderA, holderB, holderC), holderA, holderB, holderC)

	return shownCast{
		first: first,
		toD:   valid(t, first, seats{artifacts.NewSeat(signer(holderC)): who.member(newcomerD)}),
		toE:   valid(t, first, seats{artifacts.NewSeat(signer(holderB)): who.member(newcomerE)}),
	}
}

func invitationTo(manifest artifacts.VaultManifest, state vault.InvitationState) vault.Invitation {
	invitation := invitationFor(manifest.Hash(), state)
	invitation.InvitationID = ids.NewInvitationID()
	invitation.VaultID = ids.VaultID(manifest.VaultID)

	return invitation
}

// listedAs is the line the managers' list holds for an invitation to a
// version at depth 1.
func listedAs(invitation vault.Invitation, shown vault.ShownState) vault.InvitationRow {
	return vault.InvitationRow{
		InvitationID: invitation.InvitationID, Kind: vault.InvitationKindReplacement, VaultID: invitation.VaultID,
		VaultHash: invitation.VaultHash, Sequence: 1, ShownState: shown,
		ReceivedAt: invitation.ReceivedAt, ExpiresAt: invitation.ExpiresAt,
	}
}

// The participants a warning can name come from the node's own records
// only: a version its managers accepted, revoked or not, and a version they
// confirmed removes this node. A proposal nobody here decided removes nobody.
func TestRemovedByAcceptancesComesFromTheNodesOwnDecisions(t *testing.T) {
	t.Parallel()

	cast := newShownCast(t)
	memory := chainMemory(cast.first)

	none, err := memory.RemovedByAcceptances()
	require.NoError(t, err)
	require.Empty(t, none)

	pending := proposed(memory, cast.toE, vault.VersionStatusPending,
		invitationTo(cast.toE, vault.InvitationStatePending))
	undecided, err := pending.RemovedByAcceptances()
	require.NoError(t, err)
	require.Empty(t, undecided, "a proposal the managers did not decide removes nobody")

	accepted := invitationTo(cast.toD, vault.InvitationStateAccepted)
	accepted.Manager = decision("accept " + cast.toD.Hash())
	accepted.Revocation = decision("revoke " + cast.toD.Hash())
	withAcceptance := proposed(pending, cast.toD, vault.VersionStatusPending, accepted)

	removed, err := withAcceptance.RemovedByAcceptances()
	require.NoError(t, err)
	require.Equal(t, []ids.SignerID{ids.SignerID(signer(holderC))}, removed,
		"the managers accepted the removal of C, and a revocation does not undo what they confirmed")

	recorded := withAcceptance
	recorded.Versions[0].Status = vault.VersionStatusRemovalOffer
	recorded.Invitations = recorded.Invitations[1:]
	recorded.Removals = []vault.RemovalRecord{{
		PreviousVaultHash: cast.first.Hash(), RemovingVaultHash: cast.toE.Hash(), RecordedAt: storedAt(),
	}}

	both, err := recorded.RemovedByAcceptances()
	require.NoError(t, err)
	require.Equal(t, []ids.SignerID{ids.SignerID(signer(holderB)), ids.SignerID(signer(holderC))}, both,
		"a removal record counts, ascending by signer id")
}

// A decision the memory cannot place is never read as "removes nobody".
func TestRemovedByAcceptancesRefusesWhatItCannotPlace(t *testing.T) {
	t.Parallel()

	cast := newShownCast(t)

	accepted := invitationTo(cast.toD, vault.InvitationStateAccepted)
	accepted.Manager = decision("accept " + cast.toD.Hash())
	unstored := withInvitations(chainMemory(cast.first), accepted)

	_, err := unstored.RemovedByAcceptances()
	require.ErrorIs(t, err, vault.ErrIncompleteMemory)

	record := chainMemory(cast.first)
	record.Removals = []vault.RemovalRecord{{
		PreviousVaultHash: cast.first.Hash(), RemovingVaultHash: cast.toE.Hash(), RecordedAt: storedAt(),
	}}

	_, err = record.RemovedByAcceptances()
	require.ErrorIs(t, err, vault.ErrIncompleteMemory)
}

// A vault is shown at the version in force for a member, joined or not, at
// the last version that seats a node the vault replaced, and with the seat
// the node holds there; a version that seats the node nowhere shows nothing.
func TestTheShownVersionSeatsTheNode(t *testing.T) {
	t.Parallel()

	cast := newShownCast(t)

	shown, seat, ok := chainMemory(cast.first).ShownVersion(ids.SignerID(signer(holderA)))
	require.True(t, ok)
	require.Equal(t, cast.first.Hash(), shown.VaultHash)
	require.Equal(t, artifacts.NewSeat(signer(holderA)), seat)

	joined := joinedMemory(cast.first, cast.toD)
	shown, seat, ok = joined.ShownVersion(ids.SignerID(signer(newcomerD)))
	require.True(t, ok)
	require.Equal(t, cast.toD.Hash(), shown.VaultHash)
	require.Equal(t, uint64(1), shown.Sequence)
	require.Equal(t, artifacts.NewSeat(signer(holderC)), seat, "the newcomer holds the seat it took")

	replaced := chainMemory(cast.first, cast.toD)
	replaced.Vault.Membership = vault.MembershipReplaced
	shown, seat, ok = replaced.ShownVersion(ids.SignerID(signer(holderC)))
	require.True(t, ok)
	require.Equal(t, cast.first.Hash(), shown.VaultHash, "a replaced node is shown its last seated version")
	require.Equal(t, artifacts.NewSeat(signer(holderC)), seat)

	_, _, ok = joined.ShownVersion(ids.SignerID(signer(newcomerE)))
	require.False(t, ok)
}

// A line of the managers' list is read back from the node's memory: the
// version, the one it follows, and the decision of this signer, its managers'
// or its own rejection.
func TestInvitationDetailReadsTheNodesRecords(t *testing.T) {
	t.Parallel()

	cast := newShownCast(t)
	memory := chainMemory(cast.first)

	firstLine := vault.InvitationRow{
		InvitationID: ids.InvitationID(memory.Vault.VaultID), Kind: vault.InvitationKindVault,
		VaultID: memory.Vault.VaultID, VaultHash: memory.Vault.VaultHash, Sequence: 0,
		ShownState: vault.ShownStateAccepted, ReceivedAt: storedAt(), ExpiresAt: storedAt().Add(time.Hour),
	}
	memory.Vault.DecidedAt = null.From(storedAt().Add(time.Minute))

	first, err := memory.InvitationDetail(firstLine)
	require.NoError(t, err)
	require.Equal(t, cast.first.Hash(), first.Manifest.Hash())
	require.False(t, first.Previous.Valid)
	require.Equal(t, null.From(vault.DecisionAccepted), first.Decision)
	require.Equal(t, null.From(storedAt().Add(time.Minute)), first.DecidedAt)

	rejectedByNode := invitationTo(cast.toD, vault.InvitationStateRejected)
	rejectedByNode.NodeRejection = decision("the node rejects " + cast.toD.Hash())
	rejectedByNode.NodeRejection.DecidedAt = storedAt().Add(2 * time.Minute)

	accepted := invitationTo(cast.toE, vault.InvitationStateAccepted)
	accepted.Manager = decision("accept " + cast.toE.Hash())
	accepted.Revocation = decision("revoke " + cast.toE.Hash())
	accepted.Revocation.DecidedAt = storedAt().Add(3 * time.Minute)

	later := proposed(memory, cast.toD, vault.VersionStatusWithdrawn, rejectedByNode)
	later = proposed(later, cast.toE, vault.VersionStatusPending, accepted)

	own, err := later.InvitationDetail(listedAs(rejectedByNode, vault.ShownStateRejected))
	require.NoError(t, err)
	require.Equal(t, null.From(vault.DecisionRejected), own.Decision, "the node's own rejection is this signer's")
	require.Equal(t, null.From(storedAt().Add(2*time.Minute)), own.DecidedAt)
	require.Equal(t, null.From(cast.first), own.Previous)

	revoked, err := later.InvitationDetail(listedAs(accepted, vault.ShownStateWithdrawn))
	require.NoError(t, err)
	require.Equal(t, null.From(vault.DecisionAccepted), revoked.Decision, "the acceptance stays signed")
	require.Equal(t, null.From(storedAt().Add(3*time.Minute)), revoked.RevokedAt)

	unknown := listedAs(invitationTo(cast.toD, vault.InvitationStatePending), vault.ShownStatePending)
	_, err = later.InvitationDetail(unknown)
	require.ErrorIs(t, err, vault.ErrIncompleteMemory, "an invitation the memory does not hold")

	elsewhere := listedAs(accepted, vault.ShownStateWithdrawn)
	elsewhere.VaultID = ids.VaultID(signer(newcomerH))
	_, err = later.InvitationDetail(elsewhere)
	require.ErrorIs(t, err, vault.ErrIncompleteMemory, "another vault's invitation")
}

// A rejection of the node's own may be forgotten only once both the
// version's deadline and the rejection lie the retention in the past; each
// half holds the rejection on its own. A rejection on a version the memory
// does not hold is remembered.
func TestARejectionIsRememberedUntilBothHalvesLieTheRetentionInThePast(t *testing.T) {
	t.Parallel()

	now := storedAt()
	cutoff := vault.RetentionCutoff(now)
	require.Equal(t, now.Add(-vault.OwnRejectionRetention), cutoff)

	require.True(t, vault.OwnRejectionForgettable(cutoff, cutoff, now))
	require.False(t, vault.OwnRejectionForgettable(cutoff.Add(time.Nanosecond), cutoff, now), "the deadline")
	require.False(t, vault.OwnRejectionForgettable(cutoff, cutoff.Add(time.Nanosecond), now), "the rejection")

	cast := newShownCast(t)
	rejected := invitationTo(cast.toD, vault.InvitationStateRejected)
	rejected.NodeRejection = decision("the node rejects " + cast.toD.Hash())

	memory := proposed(chainMemory(cast.first), cast.toD, vault.VersionStatusWithdrawn, rejected)
	deadline := memory.Versions[0].ExpiresAt
	rejectedAt := rejected.NodeRejection.DecidedAt
	later := deadline
	if rejectedAt.After(later) {
		later = rejectedAt
	}

	require.True(t, memory.RetainsOwnRejection(later.Add(vault.OwnRejectionRetention-time.Nanosecond)))
	require.False(t, memory.RetainsOwnRejection(later.Add(vault.OwnRejectionRetention)))
	require.True(t, memory.RootFixed(later), "a rejection it must remember fixes the first version")

	unplaced := withInvitations(chainMemory(cast.first), rejected)
	require.True(t, unplaced.RetainsOwnRejection(later.Add(30*vault.OwnRejectionRetention)),
		"a rejection on a version the memory does not hold is remembered")
}

// The index of a memory's versions holds exactly what ManifestOf answers:
// the first version from the vault row, a later version from its own row,
// and nothing for a hash the memory holds twice or not at all.
func TestTheManifestsIndexIsManifestOf(t *testing.T) {
	t.Parallel()

	cast := newShownCast(t)
	stored := func(manifest artifacts.VaultManifest) vault.Version {
		return vault.Version{VaultHash: manifest.Hash(), Sequence: manifest.Sequence, Manifest: manifest}
	}
	memory := vault.Memory{
		Vault:    &vault.Vault{VaultHash: cast.first.Hash(), Manifest: cast.first},
		Versions: []vault.Version{stored(cast.toD), stored(cast.toE), stored(cast.toE)},
	}

	index := memory.Manifests()
	require.Len(t, index, 2)

	for _, hash := range []string{cast.first.Hash(), cast.toD.Hash(), cast.toE.Hash(), "sha256:none"} {
		want, held := memory.ManifestOf(hash)
		got, indexed := index[hash]
		require.Equal(t, held, indexed, hash)
		require.Equal(t, want, got, hash)
	}
}
