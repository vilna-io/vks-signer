package vaultservice_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The managers' acceptance of a later version races everything else that
// decides the version's fate in its vault: another manager's acceptance of a
// sibling, a verified rejection from the hub, the node's own rejection at the
// deadline, a sibling becoming final and the managers' removal record. Each
// race is run in both orders. The first writer is stopped inside its
// transaction once it holds the vault row lock -- at an insert into the audit
// chain, or, for a writer that appends to it nothing, right after it took
// the lock -- the second is let run until it waits on that lock, and then
// the first is let go: whichever holds the vault lock first decides, and the
// other answers from what it finds under the lock.

// raceWait bounds every wait of a race.
const raceWait = 20 * time.Second

// race runs first until held reports it stopped inside its transaction with
// the vault lock, then second until it waits on a row lock, then lets first
// go with release, and returns what each answered.
func race(t *testing.T, live *chainLive, first, second func() error, hold raceHold) raceResult {
	t.Helper()

	firstDone, secondDone := make(chan error, 1), make(chan error, 1)

	// A race that fails half way still lets its first writer go, so no
	// transaction outlives the test holding the vault lock.
	var once sync.Once

	letGo := func() { once.Do(hold.release) }
	defer letGo()

	go func() { firstDone <- first() }()

	hold.held()

	go func() { secondDone <- second() }()

	pgtest.AwaitRowLockWaiters(t, live.database, 1, raceWait, "the second writer does not wait on the vault lock")
	letGo()

	return raceResult{
		first: awaitRacer(t, firstDone, "the first writer"), second: awaitRacer(t, secondDone, "the second writer"),
	}
}

// raceHold is how a race holds its first writer inside its transaction:
// held returns once it stopped there with the vault lock, release lets it go.
type raceHold struct {
	held, release func()
}

// raceResult is what each writer of a race answered.
type raceResult struct {
	first, second error
}

func awaitRacer(t *testing.T, done <-chan error, who string) error {
	t.Helper()

	select {
	case err := <-done:
		return err
	case <-time.After(raceWait):
		t.Fatalf("%s did not finish", who)

		return nil
	}
}

// atTheAuditBarrier holds every insert into the audit chain: the first
// writer stops there inside its transaction, after it locked the vault row.
func atTheAuditBarrier(t *testing.T, live *chainLive) raceHold {
	t.Helper()

	key := pgtest.InstallInsertBarrier(t, live.database, "audit_events")

	return raceHold{
		held: func() {
			pgtest.AwaitBlockedWriters(t, live.database, 1, raceWait, "the first writer does not reach the audit chain")
		},
		release: pgtest.HoldInsertBarrier(t, live.database, key),
	}
}

// holdingVaults is the vaults table the signer process uses; the first unit
// that locks the vault named stops right after it took the lock, inside its
// transaction, until it is let go.
type holdingVaults struct {
	vaultservice.ChainVaults

	mu      sync.Mutex
	vaultID ids.VaultID
	locked  chan struct{}
	release chan struct{}
}

func (h *holdingVaults) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	row, found, err := h.ChainVaults.GetLockByVaultID(ctx, vaultID)

	h.mu.Lock()
	holding := err == nil && h.locked != nil && vaultID == h.vaultID
	locked, release := h.locked, h.release

	if holding {
		h.locked = nil
	}
	h.mu.Unlock()

	if holding {
		close(locked)
		<-release
	}

	return row, found, err
}

// hold makes the next unit that locks the vault stop after the lock.
func (h *holdingVaults) hold(t *testing.T, vaultID ids.VaultID) raceHold {
	t.Helper()

	locked, letGo := make(chan struct{}), make(chan struct{})

	h.mu.Lock()
	h.vaultID, h.locked, h.release = vaultID, locked, letGo
	h.mu.Unlock()

	return raceHold{
		held: func() {
			select {
			case <-locked:
			case <-time.After(raceWait):
				t.Fatal("the first writer did not lock the vault")
			}
		},
		release: func() { close(letGo) },
	}
}

func newHoldingLive(t *testing.T) (*chainLive, *holdingVaults) {
	t.Helper()

	holding := &holdingVaults{}
	live := newChainLive(t, withVaults(func(vaults vaultservice.ChainVaults) vaultservice.ChainVaults {
		holding.ChainVaults = vaults

		return holding
	}))

	return live, holding
}

// liveOn is the acceptances that bind the node on the version.
func liveOn(memory vault.Memory, previous string) []vault.LiveAcceptance {
	var live []vault.LiveAcceptance

	for _, acceptance := range memory.LiveAcceptances() {
		if acceptance.PreviousVaultHash == previous || acceptance.PreviousVaultHash == "" {
			live = append(live, acceptance)
		}
	}

	return live
}

// Two managers accept two versions replacing the same previous version at
// once. Whichever acceptance locks the vault first is stored; the other is
// refused as a sibling, and the node holds one live acceptance on that
// previous version.
//
// Only an owner decides, and a node has exactly one owner (the owner role is
// unique among its users), so two managers are two sessions of that one
// user. What orders them is the owner's user row, which the authorization
// of every transaction of a decision locks before the vault row: a second
// acceptance started while the first holds its locks waits on that row and
// is refused on its first read, before it signs; one that signed before the
// first was stored finds the first acceptance live when it judges again
// after the locks, and its signature is discarded. Two decisions of the API
// process therefore never meet at the vault row lock; that lock is what
// orders a decision against the signer process, which takes no
// authorization lock, and the races below pin it.
func TestTwoManagersOnSiblingVersionsLeaveOneLiveAcceptance(t *testing.T) {
	t.Parallel()

	type siblings struct {
		live          *chainLive
		decisions     *apiDecisions
		member        memberVault
		winner, loser vault.Invitation
		winnerMarks   *vaultservice.AcceptBody
		loserMarks    *vaultservice.AcceptBody
		accept        func(vault.Invitation, *vaultservice.AcceptBody) func() error
		acceptSecond  func(vault.Invitation, *vaultservice.AcceptBody) func() error
	}

	prepare := func(t *testing.T, firstIndex int) siblings {
		t.Helper()

		live := newChainLive(t)
		decisions := live.decisions(t, nil)
		_, second := businessPrincipal(t, live.owner, live.ownerUnit, "fixture-owner")

		member := live.memberVault(t)
		both := []vault.Invitation{
			live.invited(t, successor(t, member.first, live.now,
				map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})),
			live.invited(t, successor(t, member.first, live.now.Add(time.Second),
				map[uuid.UUID]chainHolder{member.b.id: live.holder(t)})),
		}
		winner, loser := both[firstIndex], both[1-firstIndex]
		ctx := context.WithoutCancel(t.Context())

		return siblings{
			live: live, decisions: decisions, member: member, winner: winner, loser: loser,
			winnerMarks: decisions.marks(t, winner.InvitationID), loserMarks: decisions.marks(t, loser.InvitationID),
			accept: func(invitation vault.Invitation, body *vaultservice.AcceptBody) func() error {
				return func() error {
					_, err := decisions.accept(ctx, invitation.InvitationID, body)

					return err
				}
			},
			acceptSecond: func(invitation vault.Invitation, body *vaultservice.AcceptBody) func() error {
				return func() error {
					_, err := decisions.acceptAs(ctx, second, invitation.InvitationID, body)

					return err
				}
			},
		}
	}

	requireOneLive := func(t *testing.T, run siblings) {
		t.Helper()

		require.Equal(t, vault.InvitationStateAccepted, run.live.invitationOf(t, run.winner.VaultHash).State)
		require.Nil(t, run.live.invitationOf(t, run.loser.VaultHash).Manager, "the loser's acceptance was stored")
		require.Equal(t, []vault.LiveAcceptance{{
			PreviousVaultHash: run.member.first.Hash(), VaultHash: run.winner.VaultHash, Kind: vault.LiveKindInvitation,
		}}, liveOn(run.live.memory(t, run.member.vaultID), run.member.first.Hash()))
	}

	for _, firstIndex := range []int{0, 1} {
		order := []string{"the earlier proposal first", "the later proposal first"}[firstIndex]

		t.Run(order+", the second waiting on the first's locks", func(t *testing.T) {
			t.Parallel()

			run := prepare(t, firstIndex)
			hold := atTheAuditBarrier(t, run.live)

			outcome := race(t, run.live, run.accept(run.winner, run.winnerMarks),
				run.acceptSecond(run.loser, run.loserMarks), hold)
			winnerErr, loserErr := outcome.first, outcome.second

			require.NoError(t, winnerErr)
			require.ErrorIs(t, loserErr, errorz.InvitationSiblingLive)
			require.Equal(t, 1, run.decisions.identity.calls(), "the second acceptance was signed")
			requireOneLive(t, run)
		})

		t.Run(order+", the second signed before the first was stored", func(t *testing.T) {
			t.Parallel()

			run := prepare(t, firstIndex)

			var (
				fired     atomic.Bool
				winnerErr error
			)

			// Runs once, when the second acceptance has signed: the first is
			// decided and stored in full before the second commits.
			run.decisions.identity.afterSign = func() {
				if fired.CompareAndSwap(false, true) {
					winnerErr = run.accept(run.winner, run.winnerMarks)()
				}
			}

			loserErr := run.acceptSecond(run.loser, run.loserMarks)()

			require.NoError(t, winnerErr)
			require.ErrorIs(t, loserErr, errorz.InvitationSiblingLive)
			require.Equal(t, 2, run.decisions.identity.calls(), "both acceptances were signed")
			requireOneLive(t, run)
		})
	}
}

// A manager's acceptance and a participant's verified rejection of the same
// version. Accepted first: the rejection then withdraws the version the
// managers accepted, so the acceptance stays signed and binds the node to
// nothing. Rejected first: the acceptance finds the version withdrawn under
// the lock and is refused, its signature discarded.
func TestAnAcceptanceRacingAVerifiedRejectionEndsInOneOutcome(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, live *chainLive) (memberVault, artifacts.VaultManifest, chainHolder, vault.Invitation) {
		t.Helper()

		member := live.memberVault(t)
		next, taker := live.nextOf(t, member)

		return member, next, taker, live.invited(t, next)
	}

	notice := func(live *chainLive, next artifacts.VaultManifest, rejection pairing.SignedVaultDecision) error {
		_, err := live.service.Notice(context.WithoutCancel(t.Context()), pairing.VaultNotice{
			ManifestCanonical: next.Canonical(), Outcome: pairing.NoticeOutcomeRejected,
			Decisions: []pairing.SignedVaultDecision{rejection},
		})

		return err
	}

	t.Run("accepted first", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		decisions := live.decisions(t, nil)
		member, next, taker, invitation := setup(t, live)
		marks, rejection := decisions.marks(t, invitation.InvitationID), live.decided(t, taker, next,
			artifacts.DecisionRejected)

		hold := atTheAuditBarrier(t, live)
		outcome := race(t, live,
			func() error {
				_, err := decisions.accept(context.WithoutCancel(t.Context()), invitation.InvitationID, marks)

				return err
			},
			func() error { return notice(live, next, rejection) },
			hold)
		acceptErr, noticeErr := outcome.first, outcome.second

		require.NoError(t, acceptErr)
		require.NoError(t, noticeErr)
		require.Equal(t, vault.InvitationStateAccepted, live.invitationOf(t, next.Hash()).State)
		require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, next.Hash()))
		require.Empty(t, live.memory(t, member.vaultID).LiveAcceptances())
		require.Equal(t, "withdrawn", decisions.invitation(t, invitation.InvitationID).State)
	})

	t.Run("rejected first", func(t *testing.T) {
		t.Parallel()

		live, holding := newHoldingLive(t)
		decisions := live.decisions(t, nil)
		member, next, taker, invitation := setup(t, live)
		marks, rejection := decisions.marks(t, invitation.InvitationID), live.decided(t, taker, next,
			artifacts.DecisionRejected)

		hold := holding.hold(t, member.vaultID)
		outcome := race(t, live,
			func() error { return notice(live, next, rejection) },
			func() error {
				_, err := decisions.accept(context.WithoutCancel(t.Context()), invitation.InvitationID, marks)

				return err
			},
			hold)
		noticeErr, acceptErr := outcome.first, outcome.second

		require.NoError(t, noticeErr)
		require.ErrorIs(t, acceptErr, errorz.InvitationWithdrawn)
		require.Equal(t, 1, decisions.identity.calls(), "the acceptance was signed before the rejection was stored")
		require.Nil(t, live.invitationOf(t, next.Hash()).Manager, "an acceptance was stored on a withdrawn version")
		require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, next.Hash()))
	})
}

// A manager's acceptance and the node's own rejection at the deadline, by
// the clocks of two processes on either side of it: exactly one of them is
// the node's decision. Accepted first, the worker finds the managers'
// decision under the lock and signs nothing it stores; rejected first, the
// acceptance finds the node's rejection and is not pending any more.
func TestAnAcceptanceRacingTheDeadlineRejectionEndsInOneDecision(t *testing.T) {
	t.Parallel()

	setup := func(
		t *testing.T, live *chainLive, decisions *apiDecisions,
	) (vault.Invitation, *vaultservice.AcceptBody) {
		t.Helper()

		member := live.memberVault(t)
		proposal := successor(t, member.first, live.now.Add(-time.Hour),
			map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
		invitation := live.invited(t, proposal)
		require.Equal(t, live.now, invitation.ExpiresAt, "the worker's clock is at the deadline")

		decisions.clock.set(invitation.ExpiresAt.Add(-time.Second))

		return invitation, decisions.marks(t, invitation.InvitationID)
	}

	deadline := func(live *chainLive, invitation vault.Invitation) func() error {
		return func() error {
			_, err := live.rejections.Reject(context.WithoutCancel(t.Context()), invitation.VaultHash,
				vault.RejectionCauseDeadline)

			return err
		}
	}

	for _, acceptedFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "accepted first", false: "rejected first"}[acceptedFirst], func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			decisions := live.decisions(t, nil)
			invitation, marks := setup(t, live, decisions)
			accept := func() error {
				_, err := decisions.accept(context.WithoutCancel(t.Context()), invitation.InvitationID, marks)

				return err
			}

			hold := atTheAuditBarrier(t, live)

			if acceptedFirst {
				outcome := race(t, live, accept, deadline(live, invitation), hold)
				acceptErr, rejectErr := outcome.first, outcome.second
				require.NoError(t, acceptErr)
				require.NoError(t, rejectErr)
			} else {
				outcome := race(t, live, deadline(live, invitation), accept, hold)
				rejectErr, acceptErr := outcome.first, outcome.second
				require.NoError(t, rejectErr)
				require.ErrorIs(t, acceptErr, errorz.InvitationNotPending)
			}

			stored := live.invitationOf(t, invitation.VaultHash)
			require.Equal(t, 1, live.signer.calls(), "the node's own rejection was signed")
			require.Equal(t, 1, decisions.identity.calls(), "the managers' acceptance was signed")
			require.NotEqual(t, stored.Manager == nil, stored.NodeRejection == nil,
				"the invitation holds both decisions, or neither")
			require.Equal(t, acceptedFirst, stored.Manager != nil)
		})
	}
}

// A manager's acceptance of a version and a sibling of it becoming final.
// Accepted first: the sibling's finality withdraws the accepted version.
// Final first: the acceptance finds the version withdrawn under the lock and
// is refused. Either way the sibling is final and no acceptance of the
// version binds the node; an acceptance is never stored on a version already
// withdrawn.
func TestAnAcceptanceRacingASiblingBecomingFinalEndsInOneOutcome(t *testing.T) {
	t.Parallel()

	for _, acceptedFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "accepted first", false: "final first"}[acceptedFirst], func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			decisions := live.decisions(t, nil)

			member := live.memberVault(t)
			sibling := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
			live.invited(t, sibling)
			proposal := successor(t, member.first, live.now.Add(time.Second),
				map[uuid.UUID]chainHolder{member.b.id: live.holder(t)})
			invitation := live.invited(t, proposal)
			marks := decisions.marks(t, invitation.InvitationID)
			finality := live.acceptedByAll(t, sibling)

			accept := func() error {
				_, err := decisions.accept(context.WithoutCancel(t.Context()), invitation.InvitationID, marks)

				return err
			}
			final := func() error {
				_, err := live.service.Notice(context.WithoutCancel(t.Context()), pairing.VaultNotice{
					ManifestCanonical: sibling.Canonical(), Outcome: pairing.NoticeOutcomeAcceptedByAll,
					Decisions: finality,
				})

				return err
			}

			hold := atTheAuditBarrier(t, live)

			if acceptedFirst {
				outcome := race(t, live, accept, final, hold)
				acceptErr, finalErr := outcome.first, outcome.second
				require.NoError(t, acceptErr)
				require.NoError(t, finalErr)
				require.Equal(t, vault.InvitationStateAccepted, live.invitationOf(t, proposal.Hash()).State)
			} else {
				outcome := race(t, live, final, accept, hold)
				finalErr, acceptErr := outcome.first, outcome.second
				require.NoError(t, finalErr)
				require.ErrorIs(t, acceptErr, errorz.InvitationWithdrawn)
				require.Nil(t, live.invitationOf(t, proposal.Hash()).Manager,
					"an acceptance was stored on a version already withdrawn")
			}

			require.Equal(t, vault.VersionStatusFinal, live.status(t, sibling.Hash()))
			require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, proposal.Hash()))
			require.Empty(t, live.memory(t, member.vaultID).LiveAcceptances())
		})
	}
}

// errRemovalRefused is the managers' removal record refused because another
// acceptance of this node binds it on the same previous version.
var errRemovalRefused = errors.New("another acceptance is live on the previous version")

// recordRemoval stands in for the managers' confirmation that a version
// removing this node may follow the previous version, as the API process
// records it: in one transaction that locks the vault row first, it reads
// the memory under the lock, refuses when another acceptance of this node is
// live on the same previous version, and stores the removal record and its
// audit event.
func (l *chainLive) recordRemoval(
	ctx context.Context, auditor vaultservice.AuditAppender, vaultID ids.VaultID, removing artifacts.VaultManifest,
) error {
	return l.ownerUnit.Do(ctx, func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(l.owner).GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		versions := postgres.NewVaultVersionRepo(l.owner)

		memory, err := versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return err
		}

		if len(liveOn(memory, removing.PreviousVaultHash)) > 0 {
			return errRemovalRefused
		}

		_, err = versions.InsertRemovalRecord(ctx, vaultID, vault.RemovalRecord{
			PreviousVaultHash: removing.PreviousVaultHash, RemovingVaultHash: removing.Hash(), RecordedAt: l.now,
		})
		if err != nil {
			return err
		}

		_, err = auditor.Append(ctx, audit.VaultSubject(vaultID), audit.EventTypeVaultRemovalRecorded, removing.Hash(),
			l.now)

		return err
	})
}

// A manager's acceptance of a version and the managers' removal record for
// a sibling that removes this node, on the same previous version. Whichever
// locks the vault first is the one live acceptance there: accepted first,
// the removal record is refused; recorded first, the acceptance is refused
// as a sibling.
func TestAnAcceptanceRacingARemovalRecordEndsInOneLiveAcceptance(t *testing.T) {
	t.Parallel()

	for _, acceptedFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "accepted first", false: "recorded first"}[acceptedFirst], func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			decisions := live.decisions(t, nil)
			auditor := auditservice.NewChain(postgres.NewAuditEventRepo(live.owner), live.identity)

			member := live.memberVault(t)
			removing := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.a.id: live.holder(t)})
			live.stored(t, removing, vault.VersionStatusRemovalOffer)
			invitation := live.invited(t, successor(t, member.first, live.now.Add(time.Second),
				map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))
			marks := decisions.marks(t, invitation.InvitationID)

			accept := func() error {
				_, err := decisions.accept(context.WithoutCancel(t.Context()), invitation.InvitationID, marks)

				return err
			}
			record := func() error {
				return live.recordRemoval(context.WithoutCancel(t.Context()), auditor, member.vaultID, removing)
			}

			hold := atTheAuditBarrier(t, live)

			want := vault.LiveAcceptance{
				PreviousVaultHash: member.first.Hash(), VaultHash: removing.Hash(), Kind: vault.LiveKindRemovalRecord,
			}

			if acceptedFirst {
				outcome := race(t, live, accept, record, hold)
				acceptErr, recordErr := outcome.first, outcome.second
				require.NoError(t, acceptErr)
				require.ErrorIs(t, recordErr, errRemovalRefused)

				want = vault.LiveAcceptance{
					PreviousVaultHash: member.first.Hash(), VaultHash: invitation.VaultHash,
					Kind: vault.LiveKindInvitation,
				}
			} else {
				outcome := race(t, live, record, accept, hold)
				recordErr, acceptErr := outcome.first, outcome.second
				require.NoError(t, recordErr)
				require.ErrorIs(t, acceptErr, errorz.InvitationSiblingLive)
				require.Nil(t, live.invitationOf(t, invitation.VaultHash).Manager)
			}

			require.Equal(t, []vault.LiveAcceptance{want}, liveOn(live.memory(t, member.vaultID), member.first.Hash()))
		})
	}
}
