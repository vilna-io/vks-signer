package vaultservice_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The node's own rejection is the one vault decision it takes without its
// managers, and the first a hub's frame can cause, so these tests drive it
// the way a hostile hub would -- stops for any version, any number of times
// -- and the way the node's clock does, under the signer process's own role,
// and read back what was signed, stored and audited.

// ── driving the rejection ────────────────────────────────────────────────

// stop is the hub's notice that the client stopped the revision of manifest.
func (l *chainLive) stop(t *testing.T, manifest artifacts.VaultManifest) vault.Handled {
	t.Helper()

	return l.notify(t, manifest, pairing.NoticeOutcomeClientStopped)
}

// sweep is one batch of the deadline sweep at the fixture's clock.
func (l *chainLive) sweep(t *testing.T, limit int32) int64 {
	t.Helper()

	moved, err := l.rejections.ExpireSweep(t.Context(), l.now, limit)
	require.NoError(t, err)

	return moved
}

// requireOwnRejection checks that the version's invitation carries this
// node's own signed rejection of it, decided at the instant given, and that
// the version is withdrawn for it; it returns the rejection as stored.
func (l *chainLive) requireOwnRejection(
	t *testing.T, manifest artifacts.VaultManifest, decidedAt time.Time,
) *vault.StoredAcceptance {
	t.Helper()

	invitation := l.invitationOf(t, manifest.Hash())
	require.Equal(t, vault.InvitationStateRejected, invitation.State)
	require.Nil(t, invitation.Manager, "the node's rejection is recorded as the managers'")
	require.NotNil(t, invitation.NodeRejection)
	require.True(t, invitation.NodeRejection.DecidedAt.Equal(decidedAt),
		"decided at %s", invitation.NodeRejection.DecidedAt)
	require.Equal(t, artifact.Hash(invitation.NodeRejection.ArtifactBytes), invitation.NodeRejection.ArtifactHash)

	signed, err := artifact.Decode(invitation.NodeRejection.ArtifactBytes)
	require.NoError(t, err)

	decision, err := artifacts.DecodeVaultAcceptance(signed.Canonical)
	require.NoError(t, err)
	require.Equal(t, artifacts.DecisionRejected, decision.Decision)
	require.Equal(t, l.self.id, decision.SignerID)
	require.Equal(t, manifest.Hash(), decision.VaultHash)
	require.Equal(t, decidedAt.UnixMilli(), decision.DecidedAtUnixMs)

	decision.IdentitySignature = signed.IdentitySignature
	require.NoError(t, artifacts.VerifyVaultDecision(manifest, artifacts.SignedVaultDecision{
		Acceptance: decision, IdentityPublicKey: l.self.public,
	}), "the rejection does not verify as this node's own decision on the version")

	version, ok := storedVersionOf(l.memory(t, ids.VaultID(manifest.VaultID)), manifest.Hash())
	require.True(t, ok)
	require.Equal(t, vault.VersionStatusWithdrawn, version.Status)
	require.Equal(t, null.From(vault.WithdrawalCauseOwnRejection), version.WithdrawalCause)

	return invitation.NodeRejection
}

// rejectedWith is the outcome of a stop the node answered with a rejection
// it signed and stored.
func rejectedWith(stored *vault.StoredAcceptance) vault.Handled {
	handled := vault.HandledAs(vault.HandlingRejectedByNode)
	handled.Answer = stored

	return handled
}

// answeredWith is the outcome of a stop the node answered with a decision it
// stored before.
func answeredWith(stored *vault.StoredAcceptance) vault.Handled {
	handled := vault.HandledAs(vault.HandlingAnsweredStored)
	handled.Answer = stored

	return handled
}

// refusedAs is the outcome of a frame refused by the rule given.
func refusedAs(reason vault.Reason) vault.Handled {
	refused := vault.HandledAs(vault.HandlingRefused)
	refused.Reason = reason

	return refused
}

// requireNothingWritten runs fn and checks that it wrote nothing, and signed
// nothing more.
func (l *chainLive) requireNothingWritten(t *testing.T, fn func()) {
	t.Helper()

	before, signed := l.snapshot(t), l.signer.calls()

	fn()

	require.Equal(t, before, l.snapshot(t), "something was written")
	require.Equal(t, signed, l.signer.calls(), "something was signed")
}

// rejectionEvents is the audit chain's own-rejection events.
func (l *chainLive) rejectionEvents(t *testing.T) []string {
	t.Helper()

	var rejections []string

	for _, recorded := range l.events(t) {
		if strings.HasPrefix(recorded, string(audit.EventTypeVaultVersionRejected)+" ") {
			rejections = append(rejections, recorded)
		}
	}

	return rejections
}

// requireDeletable checks that nothing that cannot be deleted names the vault:
// its invitations, versions and row delete, in a unit that then rolls back.
func (l *chainLive) requireDeletable(t *testing.T, vaultID ids.VaultID) {
	t.Helper()

	errRollBack := errors.New("roll the deletion back")

	err := l.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
		client := l.owner.TxClient(ctx)

		for _, statement := range []string{
			`DELETE FROM vault_invitations WHERE vault_id = $1`,
			`DELETE FROM vault_versions WHERE vault_id = $1`,
			`DELETE FROM vault_pending_lineages WHERE vault_id = $1`,
		} {
			_, execErr := client.Exec(ctx, statement, vaultID.UUID())
			require.NoError(t, execErr)
		}

		deleted, execErr := client.Exec(ctx, `DELETE FROM vaults WHERE vault_id = $1`, vaultID.UUID())
		require.NoError(t, execErr, "the vault cannot be deleted")
		require.Equal(t, int64(1), deleted.RowsAffected())

		return errRollBack
	})
	require.ErrorIs(t, err, errRollBack)
	require.Equal(t, 1, l.rows(t, "vaults", "vault_id = $1", vaultID.UUID()))
}

// stopped stores a proposal on the vault's first version in which c gives
// its seat to taker, created at the instant given, and has it stopped; it
// returns the proposal and what the stop did.
func (l *chainLive) stopped(
	t *testing.T, vlt memberVault, taker chainHolder, created time.Time,
) (artifacts.VaultManifest, vault.Handled) {
	t.Helper()

	proposal := successor(t, vlt.first, created, map[uuid.UUID]chainHolder{vlt.c.id: taker})
	require.Equal(t, vault.HandlingStoredPending, l.invite(t, proposal).Handling)

	return proposal, l.stop(t, proposal)
}

// newcomer stores a proposal that seats this node in a vault it is joining
// through its lineage, created at the fixture's clock.
func (l *chainLive) newcomer(t *testing.T) joinPath {
	t.Helper()

	path := l.joinPath(t, uuid.Must(uuid.NewV7()), l.now)
	require.Equal(t, vault.HandlingLineageHeld, l.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, l.invite(t, path.proposal).Handling)

	return path
}

// rejectedNewcomer is a newcomer's proposal the node rejected after a stop.
func (l *chainLive) rejectedNewcomer(t *testing.T) joinPath {
	t.Helper()

	path := l.newcomer(t)
	require.Equal(t, vault.HandlingRejectedByNode, l.stop(t, path.proposal).Handling)

	return path
}

// ── after a client stop ──────────────────────────────────────────────────

// A stop of an undecided version is answered with the node's own rejection,
// signed by its identity key at its own clock: the invitation carries it,
// the version is withdrawn for the node, and one audit event names the vault.
func TestAClientStopRejectsAnUndecidedInvitation(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, next).Handling)

	live.now = live.now.Add(time.Minute)
	handled := live.stop(t, next)

	stored := live.requireOwnRejection(t, next, live.now)
	require.Equal(t, rejectedWith(stored), handled)
	require.True(t, handled.Quiet())
	require.Equal(t, 1, live.signer.calls())
	require.Equal(t, []string{event(audit.EventTypeVaultVersionRejected, next.Hash(), vlt.vaultID)}, live.events(t))
	require.Empty(t, live.reporter.calls())
	require.Empty(t, live.requester.calls())
}

// A stop of a version the managers accepted signs nothing: their decision
// stands, and the stop is answered with it, as a new delivery of the
// invitation would be.
func TestAClientStopAfterAcceptanceSignsNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	live.invited(t, next)
	live.managersAccept(t, live.invitationOf(t, next.Hash()))
	accepted := live.invitationOf(t, next.Hash()).Manager

	live.requireNothingWritten(t, func() {
		require.Equal(t, answeredWith(accepted), live.stop(t, next))
	})
	require.Zero(t, live.signer.calls())
	require.Equal(t, vault.InvitationStateAccepted, live.invitationOf(t, next.Hash()).State)
}

// A decision the managers take while the node signs its rejection wins: the
// node finds it under the vault lock, discards its signature and stores
// nothing of its own -- after a stop and at the deadline alike.
func TestTheWorkersRejectionIsRefusedWhenADecisionExists(t *testing.T) {
	t.Parallel()

	for _, cause := range []vault.RejectionCause{vault.RejectionCauseStopped, vault.RejectionCauseDeadline} {
		t.Run(string(cause), func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			vlt := live.memberVault(t)
			next, _ := live.nextOf(t, vlt)
			live.invited(t, next)

			live.signer.afterSign = func(string) { live.managersAccept(t, live.invitationOf(t, next.Hash())) }

			var handled vault.Handled

			if cause == vault.RejectionCauseDeadline {
				live.now = live.now.Add(2 * time.Hour)
				require.Zero(t, live.sweep(t, 10), "an invitation the managers accepted was moved")
			} else {
				handled = live.stop(t, next)
			}

			invitation := live.invitationOf(t, next.Hash())
			require.Equal(t, 1, live.signer.calls(), "the node did not sign before the managers decided")
			require.Equal(t, vault.InvitationStateAccepted, invitation.State)
			require.Nil(t, invitation.NodeRejection, "the discarded signature was stored")
			require.Equal(t, []byte("the managers' acceptance of "+next.Hash()), invitation.Manager.ArtifactBytes)
			require.Equal(t, vault.VersionStatusPending, live.status(t, next.Hash()))
			require.Empty(t, live.events(t))

			if cause == vault.RejectionCauseStopped {
				require.Equal(t, answeredWith(invitation.Manager), handled,
					"the discarded rejection was answered")
			}
		})
	}
}

// A rejection the node stored is what it answers from then on -- a new
// delivery of the invitation, a repeated stop, and the same after the process
// restarted between storing and sending: the stored bytes, never signed again.
func TestAStoredRejectionIsTheAnswerToTheNextInvitation(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, next).Handling)

	handled := live.stop(t, next)
	stored := live.requireOwnRejection(t, next, live.now)
	require.Equal(t, rejectedWith(stored), handled)

	// The process stops before the answer leaves, and starts again.
	live.now = live.now.Add(time.Hour)
	live.compose(t)

	live.requireNothingWritten(t, func() {
		require.Equal(t, answeredWith(stored), live.invite(t, next))
		require.Equal(t, answeredWith(stored), live.stop(t, next))
	})
	require.Equal(t, 1, live.signer.calls())
}

// ── at the deadline ──────────────────────────────────────────────────────

// An invitation still undecided when its window closes by the node's clock
// is rejected by the node at the next sweep; before that it is not due, and
// once rejected it is not due again.
func TestTheDeadlineRejectsAnUndecidedInvitation(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, next).Handling)

	live.requireNothingWritten(t, func() {
		require.Zero(t, live.sweep(t, 10))

		handled, err := live.rejections.Reject(t.Context(), next.Hash(), vault.RejectionCauseDeadline)
		require.NoError(t, err)
		require.Equal(t, refusedAs(vault.ReasonNotDue), handled)
	})

	deadline := time.UnixMilli(next.ExpiresAtUnixMs).UTC()
	live.now = deadline

	require.Equal(t, int64(1), live.sweep(t, 10))
	live.requireOwnRejection(t, next, deadline)
	require.Equal(t, []string{event(audit.EventTypeVaultVersionRejected, next.Hash(), vlt.vaultID)}, live.events(t))

	live.now = live.now.Add(time.Hour)
	live.requireNothingWritten(t, func() { require.Zero(t, live.sweep(t, 10)) })
}

// ── a version first seen after its deadline ─────────────────────────────

// late is a version after the vault's first in which c gives its seat to a
// new holder, whose deadline lies before the fixture's clock by the margin
// given; a zero margin is a deadline at the clock itself.
func (l *chainLive) late(t *testing.T, vlt memberVault, before time.Duration) artifacts.VaultManifest {
	t.Helper()

	return successor(t, vlt.first, l.now.Add(-time.Hour-before), map[uuid.UUID]chainHolder{vlt.c.id: l.holder(t)})
}

// requireShown checks that the managers' list and their read of the one
// invitation show the version's invitation in the state given.
func requireShown(t *testing.T, reads apiReads, id ids.InvitationID, state string) {
	t.Helper()

	require.Equal(t, state, reads.invitation(t, id).State, "the single read")

	listed := reads.list(t, "", 100, 1, state)
	require.True(t, slices.ContainsFunc(listed.Items, func(item view.InvitationView) bool {
		return item.InvitationID == id.UUID()
	}), "the list filtered by %s does not hold the invitation", state)
}

// A version the node first sees after its deadline -- the deadline instant
// itself included -- is stored like any other, undecided, and the node
// rejects it at the next deadline sweep: one rejection, signed and stored,
// which is then the answer to the hub's next delivery. Until it is stored the
// managers see the invitation expired; afterwards rejected by the node; it is
// never theirs to decide. A version the node does not consider at all -- a
// window over the longest allowed -- is neither stored nor rejected.
func TestAVersionFirstSeenAfterItsDeadlineIsRejectedByTheNode(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)
	decisions := live.decisions(t, nil)
	vlt := live.memberVault(t)
	late := live.late(t, vlt, 0)
	require.True(t, time.UnixMilli(late.ExpiresAtUnixMs).Equal(live.now), "the deadline is not the clock")

	require.Equal(t, vault.HandledAs(vault.HandlingStoredPending), live.invite(t, late))
	require.Equal(t, vault.VersionStatusPending, live.status(t, late.Hash()))

	invitation := live.invitationOf(t, late.Hash())
	require.Equal(t, vault.InvitationStatePending, invitation.State)
	require.False(t, invitation.ExpiredAt.Valid, "the invitation was closed before the node could reject it")
	require.Zero(t, live.signer.calls(), "the node signed inside the unit that stored the version")
	require.Empty(t, live.events(t))

	requireShown(t, reads, invitation.InvitationID, "expired")
	require.Zero(t, reads.list(t, "", 100, 1, "pending").Total, "a version past its deadline is shown open")
	require.False(t, reads.vault(t, vlt.vaultID).ReplacementInProgress, "a version past its deadline is in progress")

	for _, decide := range []func() error{
		func() error {
			_, err := decisions.accept(t.Context(), invitation.InvitationID, decisions.marks(t, invitation.InvitationID))

			return err
		},
		func() error {
			_, err := decisions.reject(t.Context(), invitation.InvitationID)

			return err
		},
	} {
		live.requireRefusedUnsigned(t, decisions, errorz.InvitationExpired, decide)
	}

	require.Equal(t, int64(1), live.sweep(t, 10))
	stored := live.requireOwnRejection(t, late, live.now)
	require.Equal(t, []string{event(audit.EventTypeVaultVersionRejected, late.Hash(), vlt.vaultID)}, live.events(t))

	requireShown(t, reads, invitation.InvitationID, "rejected")
	require.Equal(t, "rejected", reads.invitation(t, invitation.InvitationID).Decision)
	live.requireRefusedUnsigned(t, decisions, errorz.InvitationNotPending, func() error {
		_, err := decisions.reject(t.Context(), invitation.InvitationID)

		return err
	})

	live.requireNothingWritten(t, func() {
		require.Equal(t, answeredWith(stored), live.invite(t, late))
		require.Zero(t, live.sweep(t, 10))
	})

	const month = 31 * 24 * time.Hour

	tooLong := withWindow(t, successor(t, vlt.first, live.now.Add(-month),
		map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)}), month-time.Minute)

	live.requireNothingWritten(t, func() {
		require.Equal(t, refusedAs(vault.ReasonWindowTooLong), live.invite(t, tooLong))
		require.Zero(t, live.sweep(t, 10))
	})
	require.Equal(t, 1, live.signer.calls())
}

// A node joining a vault rejects a late proposal like any participant: the
// proposal is stored on the version the vault holds, rejected at the next
// sweep with a slot of the node-wide bound on newcomer rejections, and its
// audit event names no vault, so the vault stays one that can be deleted.
func TestAnExistingJoiningVaultRejectsALateVersion(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.newcomer(t)
	late := path.next(t, live.self, live.now.Add(-2*time.Hour))

	require.Equal(t, vault.HandledAs(vault.HandlingStoredPending), live.invite(t, late))
	require.Zero(t, live.newcomerRejections(t))

	require.Equal(t, int64(1), live.sweep(t, 10), "the stored proposal on time was moved as well")
	stored := live.requireOwnRejection(t, late, live.now)
	require.Equal(t, 1, live.newcomerRejections(t))
	require.Equal(t, []string{event(audit.EventTypeVaultVersionRejected, stored.ArtifactHash, ids.VaultID{})},
		live.events(t))
	require.Equal(t, vault.InvitationStatePending, live.invitationOf(t, path.proposal.Hash()).State)
	require.Equal(t, vault.StateJoining, live.vault(t, path.vaultID).State)

	live.now = live.now.Add(25 * time.Hour)
	live.requireDeletable(t, path.vaultID)
}

// With no room in the budget a late version is stored, shown expired and
// marked so at the sweep, with nothing signed; nothing rejected before is
// evicted for it, and it stays stored for the managers to see.
func TestALateVersionWithNoRejectionSlotIsShownExpired(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)
	vlt := live.memberVault(t)
	taker := live.holder(t)

	for attempt := range vault.MaxOwnRejectionsPerPredecessor {
		live.stopped(t, vlt, taker, live.now.Add(time.Duration(attempt)*time.Millisecond))
	}

	late := live.late(t, vlt, time.Minute)
	require.Equal(t, vault.HandledAs(vault.HandlingStoredPending), live.invite(t, late))
	require.Equal(t, int64(1), live.sweep(t, 10))

	invitation := live.invitationOf(t, late.Hash())
	require.Equal(t, vault.InvitationStateExpired, invitation.State)
	require.Nil(t, invitation.Latest())
	require.Equal(t, vault.VersionStatusPending, live.status(t, late.Hash()))
	requireShown(t, reads, invitation.InvitationID, "expired")

	require.Equal(t, vault.MaxOwnRejectionsPerPredecessor, live.signer.calls())
	require.Equal(t, vault.MaxOwnRejectionsPerPredecessor,
		live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"), "a rejection was evicted for nothing")
	live.requireNothingWritten(t, func() { require.Zero(t, live.sweep(t, 10)) })
}

// A vault marked as restored from a backup signs nothing for a late version:
// the version is not taken at all, and one stored before the mark is marked
// expired by the sweep with no decision.
func TestARestoredNodeSignsNothingOnALateVersion(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)
	vlt := live.memberVault(t)
	storedFirst := live.late(t, vlt, time.Minute)
	require.Equal(t, vault.HandledAs(vault.HandlingStoredPending), live.invite(t, storedFirst))
	live.markRestored(t, vlt.vaultID)

	live.requireNothingWritten(t, func() {
		require.Equal(t, refusedAs(vault.ReasonRestoredFromBackup), live.invite(t, live.late(t, vlt, time.Minute)))
	})

	require.Equal(t, int64(1), live.sweep(t, 10))

	invitation := live.invitationOf(t, storedFirst.Hash())
	require.Equal(t, vault.InvitationStateExpired, invitation.State)
	require.Nil(t, invitation.Latest())
	requireShown(t, reads, invitation.InvitationID, "expired")
	require.Zero(t, live.signer.calls())
	require.Empty(t, live.events(t))
}

// No late version is rejected where the node does not reject on its own: in
// a vault it gave up its seat in nothing is recorded; a version it accepted
// itself, known by hash, or one the managers hold as a removal offer, is not
// stored as an invitation, so the sweep finds nothing to sign.
func TestALateVersionTheNodeIsBoundOnIsNotRejected(t *testing.T) {
	t.Parallel()

	t.Run("a vault the node left", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vlt := live.gaveUpSeat(t)

		live.requireNothingWritten(t, func() {
			require.Equal(t, refusedAs(vault.ReasonMembershipReplaced), live.invite(t, live.late(t, vlt, time.Minute)))
		})
		require.Zero(t, live.signer.calls())
	})

	t.Run("an own acceptance known by hash", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vlt := live.memberVault(t)
		late := live.late(t, vlt, time.Minute)
		live.seed(t, vlt.vaultID, func(ctx context.Context) error {
			return postgres.NewVaultVersionRepo(live.owner).InsertHashOnly(ctx, vlt.vaultID,
				vault.HashOnly{VaultHash: late.Hash(), Sequence: null.Null[uint64]{}},
				live.own(t, late.Hash(), artifacts.DecisionAccepted).Encode(), live.now)
		})

		require.Equal(t, vault.HandledAs(vault.HandlingHashOnlyUpdated), live.invite(t, late))
		require.Zero(t, live.rows(t, "vault_invitations", "vault_hash = $1", late.Hash()))
		live.requireNothingWritten(t, func() { require.Zero(t, live.sweep(t, 10)) })
	})

	t.Run("a removal offer", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vlt := live.memberVault(t)
		removing := successor(t, vlt.first, live.now.Add(-time.Hour-time.Minute),
			map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
		live.now = time.UnixMilli(removing.CreatedAtUnixMs).UTC()
		require.Equal(t, vault.HandledAs(vault.HandlingRemovalOfferStored),
			live.notify(t, removing, pairing.NoticeOutcomeProposed))

		live.now = live.now.Add(2 * time.Hour)
		live.requireNothingWritten(t, func() {
			require.Equal(t, vault.DroppedFor(vault.DropReasonVersionStored), live.invite(t, removing))
			require.Zero(t, live.sweep(t, 10))
		})
		require.Zero(t, live.signer.calls())
	})
}

// A late version announced again is answered as stored and judged no
// further: before the sweep with no decision, after it with the rejection,
// also after a stop and a day later while the rejection is remembered. It is
// rejected once.
func TestALateVersionAnnouncedAgainIsRejectedOnce(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	late := live.late(t, vlt, time.Minute)
	require.Equal(t, vault.HandledAs(vault.HandlingStoredPending), live.invite(t, late))

	live.requireNothingWritten(t, func() {
		require.Equal(t, vault.HandledAs(vault.HandlingAnsweredStored), live.invite(t, late))
	})

	require.Equal(t, int64(1), live.sweep(t, 10))
	stored := live.requireOwnRejection(t, late, live.now)

	for range 2 {
		live.requireNothingWritten(t, func() {
			require.Equal(t, answeredWith(stored), live.invite(t, late))
			require.Equal(t, answeredWith(stored), live.stop(t, late))
			require.Zero(t, live.sweep(t, 10))
		})

		live.now = live.now.Add(23 * time.Hour)
	}

	require.Equal(t, 1, live.signer.calls())
	require.Len(t, live.rejectionEvents(t), 1)
}

// The sweep signs nothing in a vault marked as restored from a backup -- the
// node cannot know what it decided there before the backup -- and marks its
// overdue invitations expired with no decision in the same pass, while a due
// invitation of another vault is rejected. A stop there signs nothing either.
func TestARestoredVaultIsSkippedByTheSweepAndMarkedExpired(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	restored := live.memberVault(t)
	member := live.memberVault(t)

	inRestored := successor(t, restored.first, live.now.Add(-time.Minute),
		map[uuid.UUID]chainHolder{restored.c.id: live.holder(t)})
	stoppedThere, _ := live.nextOf(t, restored)
	inMember, _ := live.nextOf(t, member)
	live.invited(t, inRestored)
	live.invited(t, stoppedThere)
	live.invited(t, inMember)
	live.markRestored(t, restored.vaultID)

	live.requireNothingWritten(t, func() {
		require.Equal(t, refusedAs(vault.ReasonRestoredFromBackup), live.stop(t, stoppedThere))
	})

	// One invitation per statement: the restored vault's are not in the batch
	// the node signs for, so the member's is rejected in the first pass, and
	// the restored vault's are marked expired one per pass beside it.
	live.now = live.now.Add(2 * time.Hour)
	require.Equal(t, int64(2), live.sweep(t, 1), "the restored vault held up the sweep")
	require.Equal(t, int64(1), live.sweep(t, 1))
	require.Zero(t, live.sweep(t, 1))

	live.requireOwnRejection(t, inMember, live.now)
	require.Equal(t, 1, live.signer.calls(), "the node signed in a restored vault")

	for _, unsigned := range []artifacts.VaultManifest{inRestored, stoppedThere} {
		invitation := live.invitationOf(t, unsigned.Hash())
		require.Equal(t, vault.InvitationStateExpired, invitation.State)
		require.Nil(t, invitation.Latest(), "a decision was recorded in a restored vault")
	}

	require.Equal(t, []string{event(audit.EventTypeVaultVersionRejected, inMember.Hash(), member.vaultID)},
		live.events(t))
}

// A stop or a deadline in a vault marked as restored from a backup while the
// node was signing is refused, and its signature is discarded unrecorded.
func TestAVaultMarkedRestoredWhileTheNodeSignsRecordsNoDecision(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	stopped, _ := live.nextOf(t, vlt)
	due := successor(t, vlt.first, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.invited(t, stopped)
	live.invited(t, due)

	live.signer.afterSign = func(string) { live.markRestored(t, vlt.vaultID) }
	require.Equal(t, refusedAs(vault.ReasonRestoredFromBackup), live.stop(t, stopped))
	require.Equal(t, vault.InvitationStatePending, live.invitationOf(t, stopped.Hash()).State)

	live.signer.afterSign = nil
	require.NoError(t, live.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, err := postgres.NewVaultRepo(live.owner).SetRestoredFromBackup(ctx, vlt.vaultID, false, live.now)

		return err
	}))

	live.signer.afterSign = func(string) { live.markRestored(t, vlt.vaultID) }
	live.now = live.now.Add(2 * time.Hour)

	handled, err := live.rejections.Reject(t.Context(), due.Hash(), vault.RejectionCauseDeadline)
	require.NoError(t, err)
	require.Equal(t, refusedAs(vault.ReasonRestoredFromBackup), handled)
	require.Equal(t, vault.InvitationStateExpired, live.invitationOf(t, due.Hash()).State)

	require.Equal(t, 2, live.signer.calls())
	require.Empty(t, live.events(t), "a discarded signature was audited")
	require.Nil(t, live.invitationOf(t, stopped.Hash()).NodeRejection)
	require.Nil(t, live.invitationOf(t, due.Hash()).NodeRejection)
}

// A vault this node gave up its seat in records nothing more: no stop is
// rejected there, and the sweep does not sign at the deadline but marks the
// invitation expired with no decision, so it is not read again.
func TestAVaultThisNodeLeftSignsNoOwnRejection(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.gaveUpSeat(t)
	open, _ := live.nextOf(t, vlt)
	live.invited(t, open)

	live.requireNothingWritten(t, func() {
		require.Equal(t, refusedAs(vault.ReasonMembershipReplaced), live.stop(t, open))

		handled, err := live.rejections.Reject(t.Context(), open.Hash(), vault.RejectionCauseStopped)
		require.NoError(t, err)
		require.Equal(t, refusedAs(vault.ReasonMembershipReplaced), handled)
	})

	events := live.events(t)
	live.now = live.now.Add(2 * time.Hour)

	require.Equal(t, int64(2), live.sweep(t, 10), "both open invitations of the vault expire")
	require.Zero(t, live.signer.calls())
	require.Equal(t, events, live.events(t))

	invitation := live.invitationOf(t, open.Hash())
	require.Equal(t, vault.InvitationStateExpired, invitation.State)
	require.Nil(t, invitation.Latest())

	live.requireNothingWritten(t, func() { require.Zero(t, live.sweep(t, 10)) })
}

// The node never signs a rejection of a first version, of a version it holds
// no invitation to (an unknown one, a removal offer), or of a version an
// acceptance of its own binds -- one it knows only by hash after a restore.
func TestTheNodeRejectsOnlyAnInvitationItHolds(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	unknown, _ := live.nextOf(t, vlt)
	removing := successor(t, vlt.first, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	require.Equal(t, vault.HandledAs(vault.HandlingRemovalOfferStored),
		live.notify(t, removing, pairing.NoticeOutcomeProposed))

	live.requireNothingWritten(t, func() {
		require.Equal(t, refusedAs(vault.ReasonManifestInvalid), live.stop(t, vlt.first))
		require.Equal(t, unplaced(), live.stop(t, unknown))
		require.Equal(t, unplaced(), live.stop(t, removing))

		for _, hash := range []string{vlt.first.Hash(), unknown.Hash(), removing.Hash(), hashOf("nothing")} {
			handled, err := live.rejections.Reject(t.Context(), hash, vault.RejectionCauseStopped)
			require.NoError(t, err)
			require.Equal(t, unplaced(), handled)
		}
	})

	accepted := successor(t, vlt.first, live.now.Add(2*time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.invited(t, accepted)
	live.seed(t, vlt.vaultID, func(ctx context.Context) error {
		return postgres.NewVaultVersionRepo(live.owner).InsertHashOnly(ctx, vlt.vaultID,
			vault.HashOnly{VaultHash: accepted.Hash(), Sequence: null.From(uint64(1))},
			live.own(t, accepted.Hash(), artifacts.DecisionAccepted).Encode(), live.now)
	})

	live.requireNothingWritten(t, func() {
		require.Equal(t, refusedAs(vault.ReasonOwnAcceptance), live.stop(t, accepted))
	})

	// A version a participant's verified rejection withdrew keeps its
	// invitation undecided; the node does not reject it again.
	withdrawn := successor(t, vlt.first, live.now.Add(3*time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	live.invited(t, withdrawn)
	live.notify(t, withdrawn, pairing.NoticeOutcomeRejected,
		live.decided(t, vlt.b, withdrawn, artifacts.DecisionRejected))
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, withdrawn.Hash()))

	live.requireNothingWritten(t, func() {
		require.Equal(t, refusedAs(vault.ReasonNotPending), live.stop(t, withdrawn))
	})

	live.now = live.now.Add(2 * time.Hour)
	require.Equal(t, int64(2), live.sweep(t, 10))

	for _, unsigned := range []artifacts.VaultManifest{accepted, withdrawn} {
		invitation := live.invitationOf(t, unsigned.Hash())
		require.Equal(t, vault.InvitationStateExpired, invitation.State)
		require.Nil(t, invitation.Latest())
	}

	require.Zero(t, live.signer.calls())
	require.Empty(t, live.rejectionEvents(t))
}

// ── the budget ───────────────────────────────────────────────────────────

// Eight stops on one previous version are eight rejections; a ninth version
// is stored all the same, its managers can accept it, and its acceptance by
// all its participants makes it final.
func TestEightStoppedAttemptsThenANinthThatIsAcceptedBecomesFinal(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	taker := live.holder(t)

	for attempt := range vault.MaxOwnRejectionsPerPredecessor {
		proposal, handled := live.stopped(t, vlt, taker, live.now.Add(time.Duration(attempt)*time.Millisecond))
		require.Equal(t, rejectedWith(live.requireOwnRejection(t, proposal, live.now)), handled)
	}

	ninth := successor(t, vlt.first, live.now.Add(time.Second), map[uuid.UUID]chainHolder{vlt.c.id: taker})
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, ninth).Handling)
	live.managersAccept(t, live.invitationOf(t, ninth.Hash()))

	handled := live.notify(t, ninth, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, ninth)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, changesOf(handled))
	require.Equal(t, vault.VersionStatusFinal, live.status(t, ninth.Hash()))
	require.Equal(t, uint64(1), live.vault(t, vlt.vaultID).FinalSequence)
	require.Equal(t, vault.MaxOwnRejectionsPerPredecessor, live.signer.calls())
}

// A ninth stop on the same previous version within a day of the eighth signs
// nothing at all -- the budget is read before the node signs -- and leaves
// the invitation pending for its managers.
func TestANinthStopWithinTwentyFourHoursSignsNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	taker := live.holder(t)

	for attempt := range vault.MaxOwnRejectionsPerPredecessor {
		_, handled := live.stopped(t, vlt, taker, live.now.Add(time.Duration(attempt)*time.Millisecond))
		require.Equal(t, vault.HandlingRejectedByNode, handled.Handling)
	}

	ninth := successor(t, vlt.first, live.now.Add(time.Second), map[uuid.UUID]chainHolder{vlt.c.id: taker})
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, ninth).Handling)

	live.now = live.now.Add(23 * time.Hour)
	live.requireNothingWritten(t, func() {
		handled := live.stop(t, ninth)
		require.Equal(t, vault.HandledAs(vault.HandlingNoRejectionSlot), handled)
		require.False(t, handled.Quiet())
	})

	require.Equal(t, vault.MaxOwnRejectionsPerPredecessor, live.signer.calls())
	require.Equal(t, vault.InvitationStatePending, live.invitationOf(t, ninth.Hash()).State)
	require.Len(t, live.rejectionEvents(t), vault.MaxOwnRejectionsPerPredecessor)
}

// At the deadline with no room in the budget the node signs nothing and
// marks the invitation expired with no decision; nothing it rejected before
// is evicted for it.
func TestTheDeadlineWithoutASlotMarksTheInvitationExpired(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	taker := live.holder(t)

	for attempt := range vault.MaxOwnRejectionsPerPredecessor {
		live.stopped(t, vlt, taker, live.now.Add(time.Duration(attempt)*time.Millisecond))
	}

	ninth := successor(t, vlt.first, live.now.Add(time.Second), map[uuid.UUID]chainHolder{vlt.c.id: taker})
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, ninth).Handling)

	live.now = live.now.Add(2 * time.Hour)
	require.Equal(t, int64(1), live.sweep(t, 10))

	invitation := live.invitationOf(t, ninth.Hash())
	require.Equal(t, vault.InvitationStateExpired, invitation.State)
	require.Nil(t, invitation.Latest())
	require.Equal(t, vault.MaxOwnRejectionsPerPredecessor, live.signer.calls())
	require.Equal(t, vault.MaxOwnRejectionsPerPredecessor,
		live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"), "a rejection was evicted for nothing")
	require.Len(t, live.events(t), vault.MaxOwnRejectionsPerPredecessor)
}

// A rejection the node evicted, once its deadline and the rejection itself
// lie a day in the past, is forgotten: the same version announced again is
// stored again and rejected anew at the sweep, in a slot the budget makes by
// forgetting the oldest rejection it may. A newcomer's vault evicted that way
// is gone whole, and its proposal announced again leaves no row and no
// answer.
func TestAnEvictedRejectedVersionAnnouncedAgainIsRejectedAgain(t *testing.T) {
	t.Parallel()

	t.Run("member", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vlt := live.memberVault(t)
		taker := live.holder(t)

		var first artifacts.VaultManifest

		for attempt := range vault.MaxOwnRejectionsPerPredecessor {
			live.now = live.now.Add(time.Millisecond)

			proposal, _ := live.stopped(t, vlt, taker, live.now)
			if attempt == 0 {
				first = proposal
			}
		}

		live.now = live.now.Add(25*time.Hour + time.Minute)

		ninth, handled := live.stopped(t, vlt, taker, live.now)
		require.Equal(t, rejectedWith(live.requireOwnRejection(t, ninth, live.now)), handled)
		require.Empty(t, live.status(t, first.Hash()), "the oldest rejection was not evicted")
		require.Zero(t, live.rows(t, "vault_invitations", "vault_hash = $1", first.Hash()))

		require.Equal(t, vault.HandledAs(vault.HandlingStoredPending), live.invite(t, first))
		require.Equal(t, int64(1), live.sweep(t, 10))
		live.requireOwnRejection(t, first, live.now)
		require.Equal(t, vault.MaxOwnRejectionsPerPredecessor,
			live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"), "the budget grew")
		require.Equal(t, vault.MaxOwnRejectionsPerPredecessor+2, live.signer.calls())
	})

	t.Run("newcomer", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		evicted := live.rejectedNewcomer(t)

		for range vault.MaxRejectedNewcomerProposals - 1 {
			live.now = live.now.Add(time.Millisecond)
			live.rejectedNewcomer(t)
		}

		live.now = live.now.Add(25*time.Hour + time.Minute)
		live.rejectedNewcomer(t)
		require.Zero(t, live.rows(t, "vaults", "vault_id = $1", evicted.vaultID.UUID()), "the vault was not evicted")

		require.Equal(t, vault.HandlingLineageHeld,
			live.sendLineage(t, evicted.vaultID, evicted.lineage...).Handling)

		handled := live.invite(t, evicted.proposal)
		require.Equal(t, vault.DroppedFor(vault.DropReasonNoVault), handled)
		require.Nil(t, handled.Answer)
		require.Zero(t, live.rows(t, "vaults", "vault_id = $1", evicted.vaultID.UUID()))
		require.Zero(t, live.rows(t, "vault_versions", "vault_id = $1", evicted.vaultID.UUID()))
	})
}

// ── a newcomer ───────────────────────────────────────────────────────────

// A node joining a vault rejects its proposal after a stop like any
// participant, and its audit event names no vault, so the vault stays one
// that can be deleted.
func TestANewcomerRejectsAfterAClientStop(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.newcomer(t)

	handled := live.stop(t, path.proposal)
	stored := live.requireOwnRejection(t, path.proposal, live.now)
	require.Equal(t, rejectedWith(stored), handled)
	require.Equal(t, []string{event(audit.EventTypeVaultVersionRejected, stored.ArtifactHash, ids.VaultID{})},
		live.events(t))
	require.Equal(t, vault.StateJoining, live.vault(t, path.vaultID).State)
	live.requireDeletable(t, path.vaultID)
}

// A newcomer rejects at the deadline too, with one audit event and no vault
// subject; once the retention passed the vault row can still be deleted.
func TestANewcomerRejectsAtTheDeadline(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.newcomer(t)

	live.now = time.UnixMilli(path.proposal.ExpiresAtUnixMs).UTC().Add(time.Second)
	require.Equal(t, int64(1), live.sweep(t, 10))

	stored := live.requireOwnRejection(t, path.proposal, live.now)
	require.Equal(t, []string{event(audit.EventTypeVaultVersionRejected, stored.ArtifactHash, ids.VaultID{})},
		live.events(t))

	live.now = live.now.Add(25 * time.Hour)
	live.requireDeletable(t, path.vaultID)
}

// A second proposal in a vault the node is joining is rejected with a slot
// of its own: an honest retry of the same new node is released like the
// first.
func TestASecondNewcomerProposalInTheSameVaultGetsItsOwnRejection(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.rejectedNewcomer(t)

	retry := path.next(t, live.self, live.now.Add(time.Millisecond))
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, retry).Handling)

	handled := live.stop(t, retry)
	stored := live.requireOwnRejection(t, retry, live.now)
	require.Equal(t, rejectedWith(stored), handled)
	require.Equal(t, 2, live.rows(t, "vault_invitations", "vault_id = $1 AND node_rejected_at IS NOT NULL",
		path.vaultID.UUID()))
	require.Len(t, live.rejectionEvents(t), 2)
	require.Empty(t, live.eventsOf(t, path.vaultID), "a newcomer's rejection named the vault")
}

// A hub's rejected notice for a proposal the node already rejected changes
// nothing -- signed by a fabricated participant or a real one -- and adds no
// event naming the vault, so the bound on newcomer rejections still deletes
// the vault whole once its retention passed.
func TestANodeRejectedJoiningVaultStaysDeletableAfterAHostileRejectedNotice(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.rejectedNewcomer(t)

	live.requireNothingWritten(t, func() {
		live.notify(t, path.proposal, pairing.NoticeOutcomeRejected,
			live.fabricatedBy(t, path.x.id, path.proposal, artifacts.DecisionRejected))
		live.notify(t, path.proposal, pairing.NoticeOutcomeRejected,
			live.decided(t, path.x, path.proposal, artifacts.DecisionRejected))
	})
	require.Empty(t, live.eventsOf(t, path.vaultID))

	live.now = live.now.Add(25*time.Hour + time.Minute)

	for range vault.MaxRejectedNewcomerProposals - 1 {
		live.rejectedNewcomer(t)
	}

	require.Equal(t, 1, live.rows(t, "vaults", "vault_id = $1", path.vaultID.UUID()))
	live.rejectedNewcomer(t)
	require.Zero(t, live.rows(t, "vaults", "vault_id = $1", path.vaultID.UUID()), "the vault was not evicted")
}

// ── a hostile stream ─────────────────────────────────────────────────────

// requireAtMostPerDay checks that no 24 hours hold more than bound of the
// instants, and returns how many there are.
func requireAtMostPerDay(t *testing.T, instants []time.Time, bound int, what string) int {
	t.Helper()

	for index, from := range instants {
		within := 0

		for _, at := range instants[index:] {
			if at.Before(from.Add(24 * time.Hour)) {
				within++
			}
		}

		require.LessOrEqual(t, within, bound, "%d %s in the 24 hours from %s", within, what, from)
	}

	return len(instants)
}

// A hub stopping every version it proposes, across four days of the node's
// clock, gets at most eight rejections per vault and previous version and at
// most sixteen newcomer rejections across the node in any 24 hours, the
// budget coming back only as rejections age past their margin; the audit
// chain grows by exactly those rejections and nothing else, and nothing is
// signed that is not stored.
func TestAHostileStreamYieldsBoundedOwnRejections(t *testing.T) {
	t.Parallel()

	const (
		proposals = 200
		span      = 96 * time.Hour
	)

	step := span / proposals

	t.Run("one previous version", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vlt := live.memberVault(t)
		taker := live.holder(t)
		start := live.now

		var rejected []time.Time

		for index := range proposals {
			live.now = start.Add(time.Duration(index) * step)

			_, handled := live.stopped(t, vlt, taker, live.now)
			require.Contains(t, []vault.Handling{vault.HandlingRejectedByNode, vault.HandlingNoRejectionSlot},
				handled.Handling)

			if handled.Handling == vault.HandlingRejectedByNode {
				rejected = append(rejected, live.now)
			}
		}

		count := requireAtMostPerDay(t, rejected, vault.MaxOwnRejectionsPerPredecessor, "rejections")
		require.Greater(t, count, vault.MaxOwnRejectionsPerPredecessor, "the budget never came back")
		require.Len(t, live.events(t), count, "the audit chain grew by more than the rejections")
		require.Len(t, live.rejectionEvents(t), count)
		require.Equal(t, count, live.signer.calls(), "the node signed rejections it did not store")
		require.LessOrEqual(t, live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"),
			vault.MaxOwnRejectionsPerPredecessor)
	})

	t.Run("newcomers", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		start := live.now
		one := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)

		var everywhere, inOne []time.Time

		for index := range proposals {
			live.now = start.Add(time.Duration(index) * step)

			var proposal artifacts.VaultManifest

			if index%2 == 0 {
				proposal = live.newcomer(t).proposal
			} else {
				proposal = one.next(t, live.self, live.now)
				live.sendLineage(t, one.vaultID, one.lineage...)
				require.Equal(t, vault.HandlingStoredPending, live.invite(t, proposal).Handling)
			}

			handled := live.stop(t, proposal)
			require.Contains(t, []vault.Handling{vault.HandlingRejectedByNode, vault.HandlingNoRejectionSlot},
				handled.Handling)

			if handled.Handling != vault.HandlingRejectedByNode {
				continue
			}

			everywhere = append(everywhere, live.now)
			if index%2 != 0 {
				inOne = append(inOne, live.now)
			}
		}

		count := requireAtMostPerDay(t, everywhere, vault.MaxRejectedNewcomerProposals, "newcomer rejections")
		require.Greater(t, count, vault.MaxRejectedNewcomerProposals, "the budget never came back")
		requireAtMostPerDay(t, inOne, vault.MaxOwnRejectionsPerPredecessor, "rejections in one vault")
		require.NotEmpty(t, inOne)

		events := live.events(t)
		require.Len(t, events, count, "the audit chain grew by more than the rejections")
		require.Len(t, live.rejectionEvents(t), count)

		for _, recorded := range events {
			require.True(t, strings.HasSuffix(recorded, " -"), "a newcomer's rejection named a vault: %s", recorded)
		}

		require.Equal(t, count, live.signer.calls(), "the node signed rejections it did not store")
		require.LessOrEqual(t, live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"),
			vault.MaxRejectedNewcomerProposals)
	})
}

// ── the slot rules, one at a time ────────────────────────────────────────

// withWindow is the manifest with its window set to length from its
// creation.
func withWindow(t *testing.T, manifest artifacts.VaultManifest, length time.Duration) artifacts.VaultManifest {
	t.Helper()

	manifest.ExpiresAtUnixMs = manifest.CreatedAtUnixMs + length.Milliseconds()
	require.NoError(t, manifest.Validate())

	return manifest
}

// A rejection holds its slot until both its deadline and the rejection lie a
// day in the past, each on its own: rejections signed at the deadline sweep
// after a long outage, whose deadlines are long past, and rejections after a
// stop long before a far deadline both keep a ninth from being signed at all.
func TestEachHalfOfTheRetentionMarginHoldsTheSlot(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		window time.Duration
		reject func(t *testing.T, live *chainLive, proposals []artifacts.VaultManifest)
	}{
		{
			name:   "deadlines long past, rejections fresh",
			window: time.Hour,
			reject: func(t *testing.T, live *chainLive, proposals []artifacts.VaultManifest) {
				t.Helper()

				live.now = live.now.Add(30 * time.Hour)
				require.Equal(t, int64(len(proposals)), live.sweep(t, 10))
			},
		},
		{
			name:   "rejections a day old, deadlines still ahead",
			window: 72 * time.Hour,
			reject: func(t *testing.T, live *chainLive, proposals []artifacts.VaultManifest) {
				t.Helper()

				for _, proposal := range proposals {
					require.Equal(t, vault.HandlingRejectedByNode, live.stop(t, proposal).Handling)
				}

				live.now = live.now.Add(25 * time.Hour)
			},
		},
	}

	for _, margin := range cases {
		t.Run(margin.name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			vlt := live.memberVault(t)
			taker := live.holder(t)

			proposals := make([]artifacts.VaultManifest, 0, vault.MaxOwnRejectionsPerPredecessor)
			for attempt := range vault.MaxOwnRejectionsPerPredecessor {
				proposal := withWindow(t, successor(t, vlt.first, live.now.Add(time.Duration(attempt)*time.Millisecond),
					map[uuid.UUID]chainHolder{vlt.c.id: taker}), margin.window)
				require.Equal(t, vault.HandlingStoredPending, live.invite(t, proposal).Handling)
				proposals = append(proposals, proposal)
			}

			margin.reject(t, live, proposals)
			require.Equal(t, vault.MaxOwnRejectionsPerPredecessor, live.signer.calls())

			ninth := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: taker})
			require.Equal(t, vault.HandlingStoredPending, live.invite(t, ninth).Handling)

			live.requireNothingWritten(t, func() {
				require.Equal(t, vault.HandledAs(vault.HandlingNoRejectionSlot), live.stop(t, ninth))
			})
			require.Equal(t, vault.MaxOwnRejectionsPerPredecessor, live.signer.calls())
		})
	}
}

// A newcomer slot another rejection takes while the node signs is found gone
// under the vault lock: the signature is discarded, nothing of it is stored
// or audited, and the invitation stays pending after a stop or is marked
// expired with no decision at the deadline.
func TestANewcomerSlotTakenWhileSigningDiscardsTheRejection(t *testing.T) {
	t.Parallel()

	for _, cause := range []vault.RejectionCause{vault.RejectionCauseStopped, vault.RejectionCauseDeadline} {
		t.Run(string(cause), func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)

			for range vault.MaxRejectedNewcomerProposals - 1 {
				live.now = live.now.Add(time.Millisecond)
				live.rejectedNewcomer(t)
			}

			target := live.newcomer(t)
			spare := live.newcomer(t)

			var (
				taken sync.Once
				after map[string]string
			)

			live.signer.afterSign = func(vaultHash string) {
				if vaultHash != target.proposal.Hash() {
					return
				}

				taken.Do(func() {
					require.Equal(t, vault.HandlingRejectedByNode, live.stop(t, spare.proposal).Handling)
					after = live.snapshot(t)
				})
			}

			var handled vault.Handled

			if cause == vault.RejectionCauseDeadline {
				live.now = time.UnixMilli(target.proposal.ExpiresAtUnixMs).UTC().Add(time.Second)

				var err error

				handled, err = live.rejections.Reject(t.Context(), target.proposal.Hash(), cause)
				require.NoError(t, err)
			} else {
				handled = live.stop(t, target.proposal)
			}

			require.Equal(t, vault.HandledAs(vault.HandlingNoRejectionSlot), handled)
			require.Equal(t, vault.MaxRejectedNewcomerProposals+1, live.signer.calls(),
				"the node did not sign before the slot was taken")
			require.Len(t, live.rejectionEvents(t), vault.MaxRejectedNewcomerProposals,
				"the discarded rejection was audited")

			invitation := live.invitationOf(t, target.proposal.Hash())
			require.Nil(t, invitation.Latest(), "the discarded rejection was stored")
			require.Equal(t, vault.VersionStatusPending, live.status(t, target.proposal.Hash()))

			if cause == vault.RejectionCauseStopped {
				require.Equal(t, vault.InvitationStatePending, invitation.State)
				require.Equal(t, after, live.snapshot(t), "the unit that found no slot kept something")
			} else {
				require.Equal(t, vault.InvitationStateExpired, invitation.State)
			}
		})
	}
}

// lockHook runs before, once, ahead of the first vault row lock.
type lockHook struct {
	vaultservice.ChainVaults

	once   sync.Once
	before func()
}

func (h *lockHook) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	h.once.Do(func() {
		if h.before != nil {
			h.before()
		}
	})

	return h.ChainVaults.GetLockByVaultID(ctx, vaultID)
}

// At the deadline, an invitation the node declined to sign for at its first
// read -- its vault was marked restored -- is marked expired unsigned even
// when the mark is gone by the time the vault is locked, and the outcome
// says the state changed rather than blaming the budget.
func TestADeadlineRefusalThatNoLongerHoldsUnderTheLockSaysSo(t *testing.T) {
	t.Parallel()

	hook := &lockHook{}
	live := newChainLive(t, withVaults(func(vaults vaultservice.ChainVaults) vaultservice.ChainVaults {
		hook.ChainVaults = vaults

		return hook
	}))
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	live.invited(t, next)
	live.markRestored(t, vlt.vaultID)
	live.now = live.now.Add(2 * time.Hour)

	hook.before = func() {
		require.NoError(t, live.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
			affected, err := postgres.NewVaultRepo(live.owner).SetRestoredFromBackup(ctx, vlt.vaultID, false, live.now)
			require.Equal(t, int64(1), affected)

			return err
		}))
	}

	handled, err := live.rejections.Reject(t.Context(), next.Hash(), vault.RejectionCauseDeadline)
	require.NoError(t, err)
	require.Equal(t, refusedAs(vault.ReasonStateChanged), handled)

	invitation := live.invitationOf(t, next.Hash())
	require.Equal(t, vault.InvitationStateExpired, invitation.State)
	require.Nil(t, invitation.Latest())
	require.Zero(t, live.signer.calls())
	require.Empty(t, live.events(t))
}

// A joining vault whose managers decided nothing stays deletable whatever
// else the node keeps there -- here its own acceptance, known only by hash,
// of a version it never saw -- so the node's own rejection in it names no
// vault in the audit chain, exactly as a withdrawal there does.
func TestAnOwnRejectionInADeletableJoiningVaultNamesNoVault(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.newcomer(t)

	unseen := hashOf("a version the node never saw")
	live.seed(t, path.vaultID, func(ctx context.Context) error {
		return postgres.NewVaultVersionRepo(live.owner).InsertHashOnly(ctx, path.vaultID,
			vault.HashOnly{VaultHash: unseen, Sequence: null.Null[uint64]{}},
			[]byte("the node's acceptance of "+unseen), live.now)
	})
	require.False(t, live.memory(t, path.vaultID).HasManagerDecision())

	live.now = live.now.Add(time.Minute)
	require.Equal(t, vault.HandlingRejectedByNode, live.stop(t, path.proposal).Handling)

	require.Empty(t, live.eventsOf(t, path.vaultID), "a rejection in a deletable joining vault named the vault")
}
