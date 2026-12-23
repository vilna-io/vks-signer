package vaultservice_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The managers' revocation of their acceptance of a later version, through
// the API process's own service over a real database, against what the
// signer process stored under its own role.

func (d *apiDecisions) revoke(ctx context.Context, id ids.InvitationID, checked bool) (view.InvitationView, error) {
	return d.revokeAs(ctx, d.principal, id, checked)
}

func (d *apiDecisions) revokeAs(
	ctx context.Context, principal auth.Principal, id ids.InvitationID, checked bool,
) (view.InvitationView, error) {
	resp, err := d.service.RevokeInvitation(ctx, principal, vaultservice.RevokeDTO{
		InvitationID: id.UUID(), ParticipantsChecked: checked,
	})

	return resp.Item, err
}

// revocable is a member vault with a later version its managers accepted,
// in which the new holder never accepted: the hub's notice that the version
// expired with the acceptances of the other two is stored, and the API's
// clock stands at the first instant a revocation is allowed.
type revocable struct {
	member     memberVault
	next       artifacts.VaultManifest
	taker      chainHolder
	invitation vault.Invitation
}

func (l *chainLive) revocable(t *testing.T, decisions *apiDecisions) revocable {
	t.Helper()

	member := l.memberVault(t)
	next, taker := l.nextOf(t, member)
	invitation := l.invited(t, next)

	_, err := decisions.accept(t.Context(), invitation.InvitationID, decisions.marks(t, invitation.InvitationID))
	require.NoError(t, err)

	l.expiredWithout(t, next, member)
	decisions.clock.set(vault.RevocableFrom(invitation.ExpiresAt))

	return revocable{member: member, next: next, taker: taker, invitation: invitation}
}

// expiredWithout stores the hub's notice that the version expired with the
// acceptances of the member vault's first two holders only.
func (l *chainLive) expiredWithout(t *testing.T, next artifacts.VaultManifest, member memberVault) {
	t.Helper()

	require.Equal(t, vault.HandledAs(vault.HandlingExpiryRecorded),
		l.notify(t, next, pairing.NoticeOutcomeExpiredIncomplete, l.acceptedBy(t, next, member.a, member.b)...))
}

// requireRevocationRefusal checks that err refuses a revocation for the
// reason named.
func requireRevocationRefusal(t *testing.T, err error, refusal vault.RevocationRefusal) {
	t.Helper()

	require.ErrorIs(t, err, errorz.InvitationRevocationNotAllowed)

	resolved := errorz.Resolve(err)
	require.NotNil(t, resolved)
	require.Equal(t, refusal.String(), resolved.Params[errorz.ParamReason])
}

// requireRevocationRefused checks that a revocation was refused for the
// reason named, before anything was signed, and wrote nothing.
func (l *chainLive) requireRevocationRefused(
	t *testing.T, decisions *apiDecisions, refusal vault.RevocationRefusal, revoke func() error,
) {
	t.Helper()

	before, signed := l.snapshot(t), decisions.identity.calls()

	requireRevocationRefusal(t, revoke(), refusal)
	require.Equal(t, signed, decisions.identity.calls(), "a refused revocation was signed")
	require.Equal(t, before, l.snapshot(t), "a refused revocation wrote something")
}

// revocationVerdict reads the revocation stored on the version's invitation
// as this node's signed decision, verified under its identity key.
func (l *chainLive) revocationVerdict(t *testing.T, vaultHash string) *artifacts.VaultAcceptance {
	t.Helper()

	stored := l.invitationOf(t, vaultHash)
	require.NotNil(t, stored.Revocation, "no revocation is stored")
	require.Equal(t, artifact.Hash(stored.Revocation.ArtifactBytes), stored.Revocation.ArtifactHash)

	signed, err := artifact.Decode(stored.Revocation.ArtifactBytes)
	require.NoError(t, err)

	decision, err := artifacts.DecodeVaultAcceptance(signed.Canonical)
	require.NoError(t, err)

	decision.IdentitySignature = signed.IdentitySignature
	require.NoError(t, decision.Verify(l.self.public), "the revocation is not this node's signature")
	require.Equal(t, l.self.id, decision.SignerID)
	require.Equal(t, vaultHash, decision.VaultHash)

	return decision
}

func revokeBy(t *testing.T, decisions *apiDecisions, id ids.InvitationID, checked bool) func() error {
	t.Helper()

	return func() error {
		_, err := decisions.revoke(context.WithoutCancel(t.Context()), id, checked)

		return err
	}
}

// A revocation signs this node's rejection of the version and stores it
// beside the managers' acceptance, which stays exactly as it was signed; the
// version is withdrawn for the node by the revocation alone, so no
// acceptance of the node binds it on the previous version any more. The
// revocation is audited by its hash, answered with the invitation as
// committed, and is the answer to the hub's next invitation of the version.
// A repeat answers the stored revocation, with the managers' confirmation
// as any revocation needs it. A later proof that every
// participant accepted the version does not move the node to it.
func TestRevocationKeepsTheAcceptanceAndWithdrawsTheVersion(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)
	run := live.revocable(t, decisions)
	id, hash, vaultID := run.invitation.InvitationID, run.next.Hash(), run.member.vaultID

	accepted := live.invitationOf(t, hash)
	shown := decisions.invitation(t, id)
	require.Equal(t, "accepted", shown.State)
	require.Equal(t, null.From(decisions.clock.Now()), shown.RevocableFrom,
		"the read shows another instant than the one the revocation is allowed from")

	answer, err := decisions.revoke(t.Context(), id, true)
	require.NoError(t, err)
	require.Equal(t, "withdrawn", answer.State)
	require.Equal(t, null.From(decisions.clock.Now()), answer.RevokedAt)
	require.False(t, answer.RevocableFrom.Valid)
	require.Equal(t, decisions.invitation(t, id), answer, "the answer is not the invitation as committed")
	require.Equal(t, 2, decisions.identity.calls(), "the acceptance and the revocation are signed once each")

	stored := live.invitationOf(t, hash)
	require.Equal(t, accepted.Manager, stored.Manager, "the managers' acceptance changed")
	require.Equal(t, vault.InvitationStateAccepted, stored.State)

	revocation := live.revocationVerdict(t, hash)
	require.Equal(t, artifacts.DecisionRejected, revocation.Decision)
	require.Equal(t, decisions.clock.Now().UnixMilli(), revocation.DecidedAtUnixMs)
	require.Equal(t, decisions.clock.Now(), stored.Revocation.DecidedAt)

	require.Equal(t, vault.VersionStatusPending, live.status(t, hash), "the revocation wrote the version's status")

	memory := live.memory(t, vaultID)
	require.True(t, memory.WithdrawnForNode(hash))
	require.Empty(t, memory.LiveAcceptances())

	events := live.eventsOf(t, vaultID)
	require.Len(t, events, 2)
	require.Equal(t, event(audit.EventTypeVaultVersionRevoked, stored.Revocation.ArtifactHash, vaultID), events[1])

	before := live.snapshot(t)

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationMarksMissing, revokeBy(t, decisions, id, false))

	again, err := decisions.revoke(t.Context(), id, true)
	require.NoError(t, err)
	require.Equal(t, answer, again)
	require.Equal(t, before, live.snapshot(t), "a repeated revocation wrote something")
	require.Equal(t, 2, decisions.identity.calls(), "a repeated revocation was signed")

	invited, err := live.service.Invited(t.Context(), run.next)
	require.NoError(t, err)
	require.Equal(t, vault.HandlingAnsweredStored, invited.Handling)
	require.Equal(t, stored.Revocation, invited.Answer, "the hub is not answered with the revocation")

	final := live.notify(t, run.next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, run.next)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeRemovedOnly}, changesOf(final))
	require.Equal(t, vault.VersionStatusPending, live.status(t, hash))

	row := live.vault(t, vaultID)
	require.Zero(t, row.FinalSequence, "the node moved to a version its managers revoked")
	require.Equal(t, vault.MembershipMember, row.Membership)
	require.Equal(t, []ids.SignerID{run.member.c.signerID()}, removedIDs(live.memory(t, vaultID)))
	require.Empty(t, live.memory(t, vaultID).Conflicts)
	require.Equal(t, "withdrawn", decisions.invitation(t, id).State)
}

// A revocation is allowed from RevocationDelay after the deadline by the
// node's clock and not a moment earlier, also when the clock steps back
// while the revocation is being signed: it is judged again under the lock,
// and its signature discarded.
func TestRevocationTooEarly(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)
	run := live.revocable(t, decisions)
	id, deadline := run.invitation.InvitationID, run.invitation.ExpiresAt

	decisions.clock.set(deadline.Add(19*time.Minute + 59*time.Second))
	live.requireRevocationRefused(t, decisions, vault.RevocationRefusalTooEarly, revokeBy(t, decisions, id, true))

	decisions.clock.set(deadline.Add(20 * time.Minute))
	decisions.identity.afterSign = func() { decisions.clock.set(deadline.Add(19*time.Minute + 59*time.Second)) }
	before := live.snapshot(t)

	requireRevocationRefusal(t, revokeBy(t, decisions, id, true)(), vault.RevocationRefusalTooEarly)
	require.Equal(t, 2, decisions.identity.calls(), "the revocation was signed in time")
	require.Equal(t, before, live.snapshot(t), "a revocation signed in time was stored on a clock before it")

	decisions.identity.afterSign = nil
	decisions.clock.set(deadline.Add(20 * time.Minute))

	require.NoError(t, revokeBy(t, decisions, id, true)())
	require.NotNil(t, live.invitationOf(t, run.next.Hash()).Revocation)
}

// A version final for the node is not revoked: neither a later version
// every participant accepted nor a vault's first version its managers
// accepted.
func TestRevocationOfAFinalVersionIsRefused(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	next, _ := live.nextOf(t, member)
	invitation := live.invited(t, next)

	_, err := decisions.accept(t.Context(), invitation.InvitationID, decisions.marks(t, invitation.InvitationID))
	require.NoError(t, err)

	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
	require.Equal(t, vault.VersionStatusFinal, live.status(t, next.Hash()))

	decisions.clock.set(vault.RevocableFrom(invitation.ExpiresAt).Add(time.Hour))

	live.requireRevocationRefused(t, decisions, vault.RevocationRefusalFinal,
		revokeBy(t, decisions, invitation.InvitationID, true))
	live.requireRevocationRefused(t, decisions, vault.RevocationRefusalFinal,
		revokeBy(t, decisions, ids.InvitationID(member.vaultID), true))
}

// A version that can no longer become final for the node is not revoked: a
// participant rejected it, a sibling of it became final, or the node gave up
// its seat in the vault.
func TestRevocationOfAWithdrawnVersionIsRefused(t *testing.T) {
	t.Parallel()

	for name, withdraw := range map[string]func(*testing.T, *chainLive, revocable){
		"a participant rejected it": func(t *testing.T, live *chainLive, run revocable) {
			t.Helper()

			live.notify(t, run.next, pairing.NoticeOutcomeRejected,
				live.decided(t, run.taker, run.next, artifacts.DecisionRejected))
			require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, run.next.Hash()))
		},
		"a sibling became final": func(t *testing.T, live *chainLive, run revocable) {
			t.Helper()

			sibling := successor(t, run.member.first, live.now.Add(time.Second),
				map[uuid.UUID]chainHolder{run.member.b.id: live.holder(t)})
			live.stored(t, sibling, vault.VersionStatusPending)
			live.notify(t, sibling, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, sibling)...)
			require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, run.next.Hash()))
		},
		"the node gave up its seat": func(t *testing.T, live *chainLive, run revocable) {
			t.Helper()

			live.seed(t, run.member.vaultID, func(ctx context.Context) error {
				_, err := postgres.NewVaultRepo(live.owner).SetMembership(ctx, run.member.vaultID,
					vault.MembershipReplaced, live.now)

				return err
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			decisions := live.decisions(t, nil)
			run := live.revocable(t, decisions)
			withdraw(t, live, run)

			live.requireRevocationRefused(t, decisions, vault.RevocationRefusalWithdrawn,
				revokeBy(t, decisions, run.invitation.InvitationID, true))
		})
	}
}

// Without the hub's notice that the version expired before every
// participant accepted it, an acceptance is not revoked however late it is;
// with the notice stored, it is.
func TestRevocationWithoutTheExpiryNoticeIsRefused(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	next, _ := live.nextOf(t, member)
	invitation := live.invited(t, next)

	_, err := decisions.accept(t.Context(), invitation.InvitationID, decisions.marks(t, invitation.InvitationID))
	require.NoError(t, err)

	decisions.clock.set(vault.RevocableFrom(invitation.ExpiresAt).Add(24 * time.Hour))

	live.requireRevocationRefused(t, decisions, vault.RevocationRefusalNoExpiryNotice,
		revokeBy(t, decisions, invitation.InvitationID, true))

	live.expiredWithout(t, next, member)
	require.NoError(t, revokeBy(t, decisions, invitation.InvitationID, true)())
}

// Only a stored notice that the version expired before every participant
// accepted it opens a revocation. The node never keeps a notice proving the
// version accepted by all -- such a version is made final instead -- and
// what is read back is judged again: if one is stored all the same, it opens
// no revocation.
func TestRevocationNeedsANoticeShortOfAnAcceptanceByAll(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	next, _ := live.nextOf(t, member)
	invitation := live.invited(t, next)

	_, err := decisions.accept(t.Context(), invitation.InvitationID, decisions.marks(t, invitation.InvitationID))
	require.NoError(t, err)

	live.seed(t, member.vaultID, func(ctx context.Context) error {
		recorded, err := postgres.NewVaultVersionRepo(live.owner).RecordExpiryNotice(ctx, member.vaultID,
			next.Hash(), vault.ExpiryNotice{Entry: live.entry(t, next), ReceivedAt: live.now})
		require.Equal(t, int64(1), recorded)

		return err
	})
	decisions.clock.set(vault.RevocableFrom(invitation.ExpiresAt))

	live.requireRevocationRefused(t, decisions, vault.RevocationRefusalNoExpiryNotice,
		revokeBy(t, decisions, invitation.InvitationID, true))
}

// The managers revoke only once they confirmed that a participant did not
// accept the version and will not.
func TestRevocationWithoutTheMarkIsRefused(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)
	run := live.revocable(t, decisions)

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationMarksMissing,
		revokeBy(t, decisions, run.invitation.InvitationID, false))
	require.NoError(t, revokeBy(t, decisions, run.invitation.InvitationID, true)())
}

// Only an acceptance of the managers that still stands is revoked: an
// invitation undecided past its deadline, one the managers or the node
// rejected, a version the node accepted only by its hash and a vault's first
// version still waiting are not, even with the expiry notice stored and the
// delay passed. An invitation the node does not hold is not found, and a
// vault marked restored revokes nothing, whatever the invitation and
// whatever else the node recorded there.
func TestEachRefusalOfARevocation(t *testing.T) {
	t.Parallel()

	type setup func(t *testing.T, live *chainLive, decisions *apiDecisions) ids.InvitationID

	overdue := func(t *testing.T, live *chainLive, decisions *apiDecisions) vault.Invitation {
		t.Helper()

		member := live.memberVault(t)
		next, _ := live.nextOf(t, member)
		invitation := live.invited(t, next)
		live.expiredWithout(t, next, member)
		decisions.clock.set(vault.RevocableFrom(invitation.ExpiresAt).Add(time.Minute))

		return invitation
	}

	cases := []struct {
		name    string
		code    *errorz.Error
		refusal vault.RevocationRefusal
		setup   setup
	}{
		{"an invitation this node does not hold", errorz.InvitationNotFound, "",
			func(*testing.T, *chainLive, *apiDecisions) ids.InvitationID { return ids.NewInvitationID() }},
		{"an undecided invitation past its deadline", nil, vault.RevocationRefusalNotAccepted,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) ids.InvitationID {
				t.Helper()

				invitation := overdue(t, live, decisions)
				require.Equal(t, "expired", decisions.invitation(t, invitation.InvitationID).State)

				return invitation.InvitationID
			}},
		{"an invitation the node rejected on its own", nil, vault.RevocationRefusalNotAccepted,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) ids.InvitationID {
				t.Helper()

				invitation := overdue(t, live, decisions)
				live.nodeRejects(t, invitation)
				require.Equal(t, "rejected", decisions.invitation(t, invitation.InvitationID).State)

				return invitation.InvitationID
			}},
		{"an invitation the managers rejected", nil, vault.RevocationRefusalNotAccepted,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) ids.InvitationID {
				t.Helper()

				member := live.memberVault(t)
				next, _ := live.nextOf(t, member)
				invitation := live.invited(t, next)
				_, err := decisions.reject(t.Context(), invitation.InvitationID)
				require.NoError(t, err)
				live.expiredWithout(t, next, member)
				decisions.clock.set(vault.RevocableFrom(invitation.ExpiresAt))

				return invitation.InvitationID
			}},
		{"a version accepted only by its hash", nil, vault.RevocationRefusalNotAccepted,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) ids.InvitationID {
				t.Helper()

				invitation := overdue(t, live, decisions)
				live.acceptedByHash(t, invitation)

				return invitation.InvitationID
			}},
		{"a vault's first version still waiting for a decision", nil, vault.RevocationRefusalNotAccepted,
			func(t *testing.T, live *chainLive, _ *apiDecisions) ids.InvitationID {
				t.Helper()

				return ids.InvitationID(live.invitedAt(t, live.now))
			}},
		{"a vault marked restored", errorz.VaultRestoredFromBackup, "",
			func(t *testing.T, live *chainLive, decisions *apiDecisions) ids.InvitationID {
				t.Helper()

				run := live.revocable(t, decisions)
				live.markRestored(t, run.member.vaultID)

				return run.invitation.InvitationID
			}},
		{"a vault's first version in a vault marked restored", errorz.VaultRestoredFromBackup, "",
			func(t *testing.T, live *chainLive, _ *apiDecisions) ids.InvitationID {
				t.Helper()

				member := live.memberVault(t)
				live.markRestored(t, member.vaultID)

				return ids.InvitationID(member.vaultID)
			}},
		// The seat first, as every decision refuses: a vault the node left
		// answers as left, marked restored or not.
		{"a vault marked restored that the node gave up its seat in", nil, vault.RevocationRefusalWithdrawn,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) ids.InvitationID {
				t.Helper()

				run := live.revocable(t, decisions)
				live.seed(t, run.member.vaultID, func(ctx context.Context) error {
					_, err := postgres.NewVaultRepo(live.owner).SetMembership(ctx, run.member.vaultID,
						vault.MembershipReplaced, live.now)

					return err
				})
				live.markRestored(t, run.member.vaultID)

				return run.invitation.InvitationID
			}},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			decisions := live.decisions(t, nil)
			id := testCase.setup(t, live, decisions)

			if testCase.code != nil {
				live.requireRefusedUnsigned(t, decisions, testCase.code, revokeBy(t, decisions, id, true))

				return
			}

			live.requireRevocationRefused(t, decisions, testCase.refusal, revokeBy(t, decisions, id, true))
		})
	}
}

// Only an owner revokes; an operator is refused before anything is read.
func TestOnlyAnOwnerRevokes(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)
	run := live.revocable(t, decisions)
	_, operator := businessPrincipal(t, live.owner, live.ownerUnit, "Second")

	before, signed := live.snapshot(t), decisions.identity.calls()

	_, err := decisions.revokeAs(t.Context(), operator, run.invitation.InvitationID, true)
	require.ErrorIs(t, err, auth.ErrForbidden)
	require.Equal(t, signed, decisions.identity.calls(), "an operator's revocation was signed")
	require.Equal(t, before, live.snapshot(t), "an operator's revocation wrote something")
}

// A new holder that never accepts keeps the managers' acceptance live past
// the deadline, and every other proposal on the same previous version is
// deferred. Once the hub's expiry notice is stored and the delay has passed,
// the managers revoke around it, and the hub's next announcement of another
// proposal is considered and can be accepted.
func TestAFailedNewNodeIsRevokedAroundAndTheNextProposalIsConsidered(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)
	ctx := t.Context()
	start := live.now

	member := live.memberVault(t)
	failed := successor(t, member.first, start, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})

	stored, err := live.service.Invited(ctx, failed)
	require.NoError(t, err)
	require.Equal(t, vault.HandlingStoredPending, stored.Handling)

	invitation := live.invitationOf(t, failed.Hash())
	_, err = decisions.accept(ctx, invitation.InvitationID, decisions.marks(t, invitation.InvitationID))
	require.NoError(t, err)

	deadline := invitation.ExpiresAt
	live.now = deadline.Add(10 * time.Minute)
	next := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})

	deferred, err := live.service.Invited(ctx, next)
	require.NoError(t, err)
	require.Equal(t, vault.HandlingDeferred, deferred.Handling, "a sibling of a live acceptance was considered")
	require.Equal(t, 1, storedTimesOf(live.memory(t, member.vaultID), failed.Hash()))
	require.Zero(t, storedTimesOf(live.memory(t, member.vaultID), next.Hash()))

	live.expiredWithout(t, failed, member)
	decisions.clock.set(vault.RevocableFrom(deadline))

	_, err = decisions.revoke(ctx, invitation.InvitationID, true)
	require.NoError(t, err)

	live.now = vault.RevocableFrom(deadline).Add(time.Minute)

	considered, err := live.service.Invited(ctx, next)
	require.NoError(t, err)
	require.Equal(t, vault.HandlingStoredPending, considered.Handling)

	decisions.clock.set(live.now.Add(time.Minute))

	nextInvitation := live.invitationOf(t, next.Hash())
	answer, err := decisions.accept(ctx, nextInvitation.InvitationID, decisions.marks(t, nextInvitation.InvitationID))
	require.NoError(t, err)
	require.Equal(t, "accepted", answer.State)
	require.Equal(t, []vault.LiveAcceptance{{
		PreviousVaultHash: member.first.Hash(), VaultHash: next.Hash(), Kind: vault.LiveKindInvitation,
	}}, live.memory(t, member.vaultID).LiveAcceptances())
}

func storedTimesOf(memory vault.Memory, vaultHash string) int {
	times := 0

	for _, version := range memory.Versions {
		if version.VaultHash == vaultHash {
			times++
		}
	}

	return times
}

// ── races ────────────────────────────────────────────────────────────────

// finality is the hub's notice that every participant accepted the version.
func (l *chainLive) finality(t *testing.T, version artifacts.VaultManifest) func() error {
	t.Helper()

	decisions := l.acceptedByAll(t, version)

	return func() error {
		_, err := l.service.Notice(context.WithoutCancel(t.Context()), pairing.VaultNotice{
			ManifestCanonical: version.Canonical(), Outcome: pairing.NoticeOutcomeAcceptedByAll,
			Decisions: decisions,
		})

		return err
	}
}

// A revocation and the hub's proof that every participant accepted the same
// version. Finality first: the revocation finds the version final under the
// lock and is refused, its signature discarded. Revoked first: the version
// is withdrawn for the node, and the proof only records the holder the
// version removed; the node does not move to the version.
func TestARevocationRacingFinalityEndsInOneOutcome(t *testing.T) {
	t.Parallel()

	t.Run("final first", func(t *testing.T) {
		t.Parallel()

		live, holding := newHoldingLive(t)
		decisions := live.decisions(t, nil)
		run := live.revocable(t, decisions)

		hold := holding.hold(t, run.member.vaultID)
		outcome := race(t, live, live.finality(t, run.next),
			revokeBy(t, decisions, run.invitation.InvitationID, true), hold)
		finalErr, revokeErr := outcome.first, outcome.second

		require.NoError(t, finalErr)
		requireRevocationRefusal(t, revokeErr, vault.RevocationRefusalFinal)
		require.Equal(t, 2, decisions.identity.calls(), "the revocation was signed before the version was final")
		require.Nil(t, live.invitationOf(t, run.next.Hash()).Revocation, "a discarded revocation was stored")
		require.Equal(t, vault.VersionStatusFinal, live.status(t, run.next.Hash()))
		require.Equal(t, uint64(1), live.vault(t, run.member.vaultID).FinalSequence)
		require.Equal(t, "final", decisions.invitation(t, run.invitation.InvitationID).State)
	})

	t.Run("revoked first", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		decisions := live.decisions(t, nil)
		run := live.revocable(t, decisions)

		hold := atTheAuditBarrier(t, live)
		outcome := race(t, live, revokeBy(t, decisions, run.invitation.InvitationID, true),
			live.finality(t, run.next), hold)
		revokeErr, finalErr := outcome.first, outcome.second

		require.NoError(t, revokeErr)
		require.NoError(t, finalErr)
		require.NotNil(t, live.invitationOf(t, run.next.Hash()).Revocation)
		require.Equal(t, vault.VersionStatusPending, live.status(t, run.next.Hash()))
		require.Zero(t, live.vault(t, run.member.vaultID).FinalSequence, "the node moved to a revoked version")
		require.Equal(t, []ids.SignerID{run.member.c.signerID()}, removedIDs(live.memory(t, run.member.vaultID)))
		require.Equal(t, "withdrawn", decisions.invitation(t, run.invitation.InvitationID).State)
	})
}

// A revocation and a participant's verified rejection of the same version.
// Rejected first: the revocation finds the version withdrawn under the lock
// and is refused, its signature discarded. Revoked first: the revocation is
// stored, and the rejection withdraws the version as well.
func TestARevocationRacingAVerifiedRejectionEndsInOneOutcome(t *testing.T) {
	t.Parallel()

	rejection := func(t *testing.T, live *chainLive, run revocable) func() error {
		t.Helper()

		decision := live.decided(t, run.taker, run.next, artifacts.DecisionRejected)

		return func() error {
			_, err := live.service.Notice(context.WithoutCancel(t.Context()), pairing.VaultNotice{
				ManifestCanonical: run.next.Canonical(), Outcome: pairing.NoticeOutcomeRejected,
				Decisions: []pairing.SignedVaultDecision{decision},
			})

			return err
		}
	}

	t.Run("rejected first", func(t *testing.T) {
		t.Parallel()

		live, holding := newHoldingLive(t)
		decisions := live.decisions(t, nil)
		run := live.revocable(t, decisions)

		hold := holding.hold(t, run.member.vaultID)
		outcome := race(t, live, rejection(t, live, run),
			revokeBy(t, decisions, run.invitation.InvitationID, true), hold)
		rejectErr, revokeErr := outcome.first, outcome.second

		require.NoError(t, rejectErr)
		requireRevocationRefusal(t, revokeErr, vault.RevocationRefusalWithdrawn)
		require.Equal(t, 2, decisions.identity.calls(), "the revocation was signed before the rejection was stored")
		require.Nil(t, live.invitationOf(t, run.next.Hash()).Revocation, "a discarded revocation was stored")
		require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, run.next.Hash()))
	})

	t.Run("revoked first", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		decisions := live.decisions(t, nil)
		run := live.revocable(t, decisions)

		hold := atTheAuditBarrier(t, live)
		outcome := race(t, live, revokeBy(t, decisions, run.invitation.InvitationID, true),
			rejection(t, live, run), hold)
		revokeErr, rejectErr := outcome.first, outcome.second

		require.NoError(t, revokeErr)
		require.NoError(t, rejectErr)
		require.NotNil(t, live.invitationOf(t, run.next.Hash()).Revocation)
		require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, run.next.Hash()))
		require.Empty(t, live.memory(t, run.member.vaultID).LiveAcceptances())
	})
}

// Two managers revoke the same acceptance at once. The second either waits
// on the first's locks and finds the revocation stored before it signs, or
// signed before the first was stored and finds it under the lock: its
// signature is discarded. Either way one revocation is stored and both are
// answered with it.
func TestTwoRevocationsAtOnceStoreOneSignature(t *testing.T) {
	t.Parallel()

	t.Run("the second waiting on the first's locks", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		decisions := live.decisions(t, nil)
		run := live.revocable(t, decisions)
		_, second := businessPrincipal(t, live.owner, live.ownerUnit, "fixture-owner")

		var secondAnswer view.InvitationView

		hold := atTheAuditBarrier(t, live)
		outcome := race(t, live, revokeBy(t, decisions, run.invitation.InvitationID, true), func() error {
			var err error

			secondAnswer, err = decisions.revokeAs(context.WithoutCancel(t.Context()), second,
				run.invitation.InvitationID, true)

			return err
		}, hold)

		require.NoError(t, outcome.first)
		require.NoError(t, outcome.second)
		require.Equal(t, 2, decisions.identity.calls(), "the second revocation was signed")
		require.Equal(t, decisions.invitation(t, run.invitation.InvitationID), secondAnswer)
		require.Len(t, live.eventsOf(t, run.member.vaultID), 2, "one acceptance and one revocation are audited")
	})

	t.Run("the second signed before the first was stored", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		decisions := live.decisions(t, nil)
		run := live.revocable(t, decisions)
		_, second := businessPrincipal(t, live.owner, live.ownerUnit, "fixture-owner")
		signedFirst := decisions.clock.Now().Add(time.Second)

		var (
			fired    atomic.Bool
			firstErr error
		)

		// Runs once, when the second revocation has signed: the first is
		// signed a second later and stored in full before the second commits.
		decisions.identity.afterSign = func() {
			if fired.CompareAndSwap(false, true) {
				decisions.clock.set(signedFirst)
				_, firstErr = decisions.revoke(context.WithoutCancel(t.Context()), run.invitation.InvitationID, true)
			}
		}

		answer, err := decisions.revokeAs(t.Context(), second, run.invitation.InvitationID, true)
		require.NoError(t, err)
		require.NoError(t, firstErr)
		require.Equal(t, 3, decisions.identity.calls(), "both revocations were signed")
		require.Equal(t, signedFirst, live.invitationOf(t, run.next.Hash()).Revocation.DecidedAt,
			"the revocation stored is not the first one committed")
		require.Equal(t, null.From(signedFirst), answer.RevokedAt)
		require.Len(t, live.eventsOf(t, run.member.vaultID), 2, "one acceptance and one revocation are audited")
	})
}

// markingRestored marks the vault as restored from a backup in the signer
// process's own unit, after the vault lock, as a restore does.
func (l *chainLive) markingRestored(t *testing.T, vaultID ids.VaultID) func() error {
	t.Helper()

	return func() error {
		ctx := context.WithoutCancel(t.Context())

		return l.workerUnit.Do(ctx, func(ctx context.Context) error {
			_, _, err := l.vaults.GetLockByVaultID(ctx, vaultID)
			if err != nil {
				return err
			}

			_, err = postgres.NewVaultRepo(l.worker).SetRestoredFromBackup(ctx, vaultID, true, l.now)

			return err
		})
	}
}

// A revocation and the restore mark set on the same vault. Marked first --
// between the revocation's first look and its lock -- the revocation finds
// the mark under the lock and is refused: its signature is discarded,
// nothing is stored, and the hub has nothing to receive. Revoked first: the
// revocation is stored, and the mark set after it changes nothing about it;
// it is still the hub's answer.
func TestARevocationRacingTheRestoreMarkEndsInOneOutcome(t *testing.T) {
	t.Parallel()

	t.Run("marked first", func(t *testing.T) {
		t.Parallel()

		live, holding := newHoldingLive(t)
		decisions := live.decisions(t, nil)
		run := live.revocable(t, decisions)

		hold := holding.hold(t, run.member.vaultID)
		outcome := race(t, live, live.markingRestored(t, run.member.vaultID),
			revokeBy(t, decisions, run.invitation.InvitationID, true), hold)
		markErr, revokeErr := outcome.first, outcome.second

		require.NoError(t, markErr)
		require.ErrorIs(t, revokeErr, errorz.VaultRestoredFromBackup)
		require.Equal(t, 2, decisions.identity.calls(), "the revocation was signed before the mark was set")

		stored := live.invitationOf(t, run.next.Hash())
		require.Nil(t, stored.Revocation, "a discarded revocation was stored")

		invited, err := live.service.Invited(t.Context(), run.next)
		require.NoError(t, err)
		require.Equal(t, stored.Manager, invited.Answer, "the hub is answered with anything but the acceptance")
		require.Len(t, live.eventsOf(t, run.member.vaultID), 1, "a discarded revocation was audited")
	})

	t.Run("revoked first", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		decisions := live.decisions(t, nil)
		run := live.revocable(t, decisions)

		hold := atTheAuditBarrier(t, live)
		outcome := race(t, live, revokeBy(t, decisions, run.invitation.InvitationID, true),
			live.markingRestored(t, run.member.vaultID), hold)
		revokeErr, markErr := outcome.first, outcome.second

		require.NoError(t, revokeErr)
		require.NoError(t, markErr)
		require.True(t, live.vault(t, run.member.vaultID).RestoredFromBackup)

		stored := live.invitationOf(t, run.next.Hash())
		require.NotNil(t, stored.Revocation)

		invited, err := live.service.Invited(t.Context(), run.next)
		require.NoError(t, err)
		require.Equal(t, stored.Revocation, invited.Answer, "the mark changed the hub's answer")
		require.Equal(t, "withdrawn", decisions.invitation(t, run.invitation.InvitationID).State)
	})
}

// A node joining a vault revokes its managers' acceptance of the proposal
// it joins with like any participant: the gate passes, the rejection is
// signed once and stored beside the acceptance, which stays as it was. The
// hub's later proof that every participant accepted the proposal does not
// make the node a member of the vault: the row stays joining, nothing is
// made final, and the node can take another proposal on the same lineage.
func TestANodeJoiningAVaultRevokesAndDoesNotJoinWithTheRevokedVersion(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	path := live.newcomer(t)
	invitation := live.invitationOf(t, path.proposal.Hash())

	_, err := decisions.accept(t.Context(), invitation.InvitationID, decisions.marks(t, invitation.InvitationID))
	require.NoError(t, err)

	accepted := live.invitationOf(t, path.proposal.Hash())

	require.Equal(t, vault.HandledAs(vault.HandlingExpiryRecorded),
		live.notify(t, path.proposal, pairing.NoticeOutcomeExpiredIncomplete,
			live.acceptedBy(t, path.proposal, path.x, path.y)...))
	decisions.clock.set(vault.RevocableFrom(invitation.ExpiresAt))

	answer, err := decisions.revoke(t.Context(), invitation.InvitationID, true)
	require.NoError(t, err)
	require.Equal(t, "withdrawn", answer.State)
	require.Equal(t, 2, decisions.identity.calls(), "the acceptance and the revocation are signed once each")

	stored := live.invitationOf(t, path.proposal.Hash())
	require.Equal(t, accepted.Manager, stored.Manager, "the managers' acceptance changed")
	require.Equal(t, artifacts.DecisionRejected, live.revocationVerdict(t, path.proposal.Hash()).Decision)
	require.Equal(t, event(audit.EventTypeVaultVersionRevoked, stored.Revocation.ArtifactHash, path.vaultID),
		live.eventsOf(t, path.vaultID)[len(live.eventsOf(t, path.vaultID))-1])

	before := live.snapshot(t)

	live.notify(t, path.proposal, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, path.proposal)...)

	row := live.vault(t, path.vaultID)
	require.Equal(t, vault.StateJoining, row.State, "the node joined the vault with a version its managers revoked")
	require.Zero(t, row.FinalSequence)
	require.Equal(t, vault.VersionStatusPending, live.status(t, path.proposal.Hash()))
	require.Empty(t, live.finals(t, path.vaultID), "a version of a revoked lineage was made final")
	require.Equal(t, before, live.snapshot(t), "the proof of a revoked version wrote something")

	next := path.next(t, live.self, live.now.Add(time.Second))
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, next).Handling,
		"the node cannot take another proposal after the revocation")
}
