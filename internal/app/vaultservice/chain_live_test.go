package vaultservice_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// memberVault is a vault whose first version this node's managers accepted:
// this node (a) and holders b and c, any two of them signing.
type memberVault struct {
	vaultID ids.VaultID
	first   artifacts.VaultManifest
	a, b, c chainHolder
}

func (l *chainLive) memberVault(t *testing.T) memberVault {
	t.Helper()

	second, third := l.holder(t), l.holder(t)
	first := l.firstVersion(t, l.self, second, third)
	vaultID := l.acceptedVault(t, first)

	// The vault's lineage brought every participant's acceptance of its
	// first version, which the row keeps.
	l.seed(t, vaultID, func(ctx context.Context) error {
		return postgres.NewVaultRepo(l.owner).SetRootEntry(ctx, vaultID, l.entry(t, first), l.now)
	})

	return memberVault{vaultID: vaultID, first: first, a: l.self, b: second, c: third}
}

// refused runs a chain change and commits whatever it wrote, so a test can
// see that a refusal wrote nothing rather than that a rollback undid it.
func (l *chainLive) refused(t *testing.T, vaultID ids.VaultID, fn chainChange) {
	t.Helper()

	before := l.snapshot(t)

	var refusal error

	require.NoError(t, l.change(t, vaultID,
		func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (
			vaultservice.ChainOutcome, error,
		) {
			outcome, err := fn(ctx, unit, m)
			refusal = err

			if errors.Is(err, vaultservice.ErrChainRefused) {
				return outcome, nil
			}

			return outcome, err
		}))

	require.ErrorIs(t, refusal, vaultservice.ErrChainRefused)
	require.Equal(t, before, l.snapshot(t), "a refused change wrote something")
	require.Empty(t, l.reporter.calls(), "a refused change reported a conflict")
}

// A version that follows the node's current final version becomes final: the
// chain reaches it, its participants are known, and exactly the holder it
// replaced is removed -- the holders it keeps are not.
func TestMakeFinalAdvancesTheChainAndRecordsParticipants(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	newcomer := live.holder(t)

	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: newcomer})
	live.invited(t, next)

	require.NoError(t, live.makeFinal(t, live.entry(t, next)))

	row := live.vault(t, vlt.vaultID)
	require.Equal(t, uint64(1), row.FinalSequence)
	require.Equal(t, vault.StateAccepted, row.State)
	require.Equal(t, vault.MembershipMember, row.Membership)
	require.Equal(t, vault.VersionStatusFinal, live.status(t, next.Hash()))

	memory := live.memory(t, vlt.vaultID)
	current, ok := memory.CurrentFinal()
	require.True(t, ok)
	require.Equal(t, next.Hash(), current.VaultHash)

	require.Equal(t, signerIDs(vlt.a, vlt.b, newcomer), chainKnown(memory)[next.Hash()])
	require.Equal(t, []ids.SignerID{vlt.c.signerID()}, removedIDs(memory))
	require.Equal(t, next.Hash(), memory.Removed[0].RemovedByVaultHash)

	require.Equal(t, []string{event(audit.EventTypeVaultVersionFinal, next.Hash(), vlt.vaultID)}, live.events(t))
	require.Empty(t, live.reporter.calls())
}

// A version the node never stored -- one a lineage brought -- is stored final
// with the entry it was made final on.
func TestMakeFinalInsertsAVersionItNeverStored(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)

	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	entry := live.entry(t, next)
	require.Empty(t, live.status(t, next.Hash()))

	require.NoError(t, live.makeFinal(t, entry))

	memory := live.memory(t, vlt.vaultID)
	require.Len(t, memory.Versions, 1)
	require.Equal(t, vault.VersionStatusFinal, memory.Versions[0].Status)
	require.Equal(t, entry.Canonical(), memory.Versions[0].Entry.Canonical())
	require.Equal(t, uint64(1), live.vault(t, vlt.vaultID).FinalSequence)
}

// A version withdrawn for the node never becomes final, whatever acceptances
// it carries: it is recorded as a conflict instead. One deeper than the
// node's current final version, that removes the holder it replaced and moves
// nothing.
func TestMakeFinalChecksWithdrawnFirst(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)

	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	live.stored(t, next, vault.VersionStatusWithdrawn)

	require.NoError(t, live.makeFinal(t, live.entry(t, next)))

	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, next.Hash()))
	require.Zero(t, live.vault(t, vlt.vaultID).FinalSequence)

	memory := live.memory(t, vlt.vaultID)
	require.Empty(t, memory.Conflicts)
	require.Equal(t, []ids.SignerID{vlt.c.signerID()}, removedIDs(memory))
	require.Empty(t, live.events(t))
	require.Empty(t, live.reporter.calls())
}

// A version withdrawn for the node at a depth its chain already reaches is a
// conflict with the node's own final version there, not a version to refuse.
func TestMakeFinalRecordsAWithdrawnVersionOfAFinalDepthAsAConflict(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)

	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	withdrawn := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.stored(t, withdrawn, vault.VersionStatusWithdrawn)
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	require.NoError(t, live.makeFinal(t, live.entry(t, withdrawn)))

	memory := live.memory(t, vlt.vaultID)
	require.Len(t, memory.Conflicts, 1)
	require.Equal(t, final.Hash(), memory.Conflicts[0].OwnVaultHash)
	require.Equal(t, withdrawn.Hash(), memory.Conflicts[0].ConflictingVaultHash)
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, withdrawn.Hash()))
	require.Equal(t, map[uint64]string{1: final.Hash()}, live.finals(t, vlt.vaultID))
}

// A change made on a memory of the vault read before its lock -- one another
// change has moved since -- is refused as the caller's defect and changes
// nothing.
func TestAChangeOnAStaleMemoryChangesNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	stale := live.memory(t, vlt.vaultID)

	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	sibling := live.entry(t, successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)}))
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))
	before := live.snapshot(t)

	err := live.change(t, vlt.vaultID,
		func(ctx context.Context, unit vaultservice.VaultUnit, _ vault.Memory) (vaultservice.ChainOutcome, error) {
			return vaultservice.MakeFinal(ctx, unit, stale, sibling)
		})
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.NotErrorIs(t, err, vaultservice.ErrChainRefused)
	require.Equal(t, before, live.snapshot(t))
}

// A version that is not the next one after the node's current final version,
// or that does not carry one verified acceptance per participant, is refused
// and changes nothing. Each subtest builds its own vault, whose version after
// the first, in which c gave its seat, is final.
func TestMakeFinalRefusesAnInvalidSuccessor(t *testing.T) {
	t.Parallel()

	type finalNext struct {
		live          *chainLive
		vlt           memberVault
		next, sibling artifacts.VaultManifest
		deeper        artifacts.VaultManifest
	}

	build := func(t *testing.T) finalNext {
		t.Helper()

		live := newChainLive(t)
		vlt := live.memberVault(t)

		next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
		sibling := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
		deeper := successor(t, next, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
		require.NoError(t, live.makeFinal(t, live.entry(t, next)))

		return finalNext{live: live, vlt: vlt, next: next, sibling: sibling, deeper: deeper}
	}

	// after is the entry of a version after previous in which leaving gives
	// its seat to a new holder.
	after := func(
		t *testing.T, f finalNext, previous artifacts.VaultManifest, leaving uuid.UUID,
	) artifacts.LineageEntry {
		t.Helper()

		return f.live.entry(t, successor(t, previous, f.live.now, map[uuid.UUID]chainHolder{leaving: f.live.holder(t)}))
	}

	for name, entryOf := range map[string]func(*testing.T, finalNext) artifacts.LineageEntry{
		"a second version of a depth already final": func(t *testing.T, f finalNext) artifacts.LineageEntry {
			t.Helper()

			return f.live.entry(t, f.sibling)
		},
		"a version two deeper": func(t *testing.T, f finalNext) artifacts.LineageEntry {
			t.Helper()

			return after(t, f, f.deeper, f.vlt.a.id)
		},
		"a forged acceptance": func(t *testing.T, f finalNext) artifacts.LineageEntry {
			t.Helper()

			forged := after(t, f, f.next, f.vlt.b.id)
			forged.Acceptances[0].Acceptance.IdentitySignature[0] ^= 0xff

			return forged
		},
		"a missing acceptance": func(t *testing.T, f finalNext) artifacts.LineageEntry {
			t.Helper()

			short := after(t, f, f.next, f.vlt.b.id)
			short.Acceptances = short.Acceptances[1:]

			return short
		},
		"a first version": func(t *testing.T, f finalNext) artifacts.LineageEntry {
			t.Helper()

			return f.live.entry(t, f.vlt.first)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := build(t)
			entry := entryOf(t, f)

			f.live.refused(t, f.vlt.vaultID, func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (
				vaultservice.ChainOutcome, error,
			) {
				return vaultservice.MakeFinal(ctx, unit, m, entry)
			})
		})
	}
}

// newcomerVault is a vault this node (n) joins: first version v0 held by x, y
// and z, then v1 in which w took z's seat, then two versions on v1 in which y
// gave its seat to u (v2a) or to u2 (v2b), and two proposals seating this node
// in w's seat: p1 on v2a, which the node rejected, and p2 on v2b, which its
// managers accepted.
type newcomerVault struct {
	vaultID                  ids.VaultID
	v0, v1, v2a, v2b, p1, p2 artifacts.VaultManifest
	x, y, z, w, u, u2, n     chainHolder
	p1Invitation             vault.Invitation
	p2Invitation             vault.Invitation
}

func (l *chainLive) newcomerVault(t *testing.T) newcomerVault {
	t.Helper()

	joining := newcomerVault{
		x: l.holder(t), y: l.holder(t), z: l.holder(t), w: l.holder(t), u: l.holder(t), u2: l.holder(t), n: l.self,
	}

	joining.v0 = l.firstVersion(t, joining.x, joining.y, joining.z)
	joining.v1 = successor(t, joining.v0, l.now, map[uuid.UUID]chainHolder{joining.z.id: joining.w})
	joining.v2a = successor(t, joining.v1, l.now, map[uuid.UUID]chainHolder{joining.y.id: joining.u})
	joining.v2b = successor(t, joining.v1, l.now, map[uuid.UUID]chainHolder{joining.y.id: joining.u2})
	joining.p1 = successor(t, joining.v2a, l.now, map[uuid.UUID]chainHolder{joining.w.id: joining.n})
	joining.p2 = successor(t, joining.v2b, l.now, map[uuid.UUID]chainHolder{joining.w.id: joining.n})

	joining.vaultID = l.joiningVault(t, joining.v0)
	joining.p1Invitation = l.newcomerProposal(t, joining.p1, l.entry(t, joining.v1), l.entry(t, joining.v2a))
	joining.p2Invitation = l.newcomerProposal(t, joining.p2, l.entry(t, joining.v1), l.entry(t, joining.v2b))
	l.nodeRejects(t, joining.p1Invitation)
	l.managersAccept(t, joining.p2Invitation)

	return joining
}

// newcomerProposal stores a joining node's proposal with the lineage entries
// that lead to it, as the signer process does.
func (l *chainLive) newcomerProposal(
	t *testing.T, proposal artifacts.VaultManifest, entries ...artifacts.LineageEntry,
) vault.Invitation {
	t.Helper()

	vaultID := ids.VaultID(proposal.VaultID)

	l.seed(t, vaultID, func(ctx context.Context) error {
		return postgres.NewVaultVersionRepo(l.owner).UpsertProvisional(ctx, vaultID, entries,
			l.now.Add(-time.Minute))
	})

	return l.invited(t, proposal)
}

// A joining node whose accepted proposal becomes final joins exactly the
// lineage of that proposal: its entries and the proposal are final over the
// first version, the lineage entry of a proposal it rejected stays a lineage
// entry for that proposal to rest on and is never made final, and there is
// one final version per depth.
func TestANewcomerJoinsOnlyThePathOfTheFinalProposal(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	joining := live.newcomerVault(t)

	require.NoError(t, live.makeFinal(t, live.entry(t, joining.p2)))

	require.Equal(t, map[uint64]string{1: joining.v1.Hash(), 2: joining.v2b.Hash(), 3: joining.p2.Hash()},
		live.finals(t, joining.vaultID))
	require.Equal(t, vault.VersionStatusProvisional, live.status(t, joining.v2a.Hash()),
		"the lineage entry the rejected proposal rests on was not kept as a lineage entry")
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, joining.p1.Hash()), "the rejected proposal moved")

	row := live.vault(t, joining.vaultID)
	require.Equal(t, vault.StateJoined, row.State)
	require.Equal(t, uint64(3), row.FinalSequence)

	current, ok := live.memory(t, joining.vaultID).CurrentFinal()
	require.True(t, ok)
	require.Equal(t, joining.p2.Hash(), current.VaultHash)
}

// A node that joined knows every participant of the lineage it joined
// through and of its proposal, and holds as removed every holder any of
// them removed -- and nothing of a lineage it did not join.
func TestANewcomerJoinsWithEveryLineageParticipantKnown(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	joining := live.newcomerVault(t)

	require.NoError(t, live.makeFinal(t, live.entry(t, joining.p2)))

	memory := live.memory(t, joining.vaultID)
	require.Equal(t, map[string][]ids.SignerID{
		joining.v0.Hash():  signerIDs(joining.x, joining.y, joining.z),
		joining.v1.Hash():  signerIDs(joining.x, joining.y, joining.w),
		joining.v2b.Hash(): signerIDs(joining.x, joining.u2, joining.w),
		joining.p2.Hash():  signerIDs(joining.x, joining.u2, joining.n),
	}, chainKnown(memory))
	require.Equal(t, signerIDs(joining.z, joining.y, joining.w), removedIDs(memory))

	row := live.vault(t, joining.vaultID)
	require.Equal(t, vault.StateJoined, row.State)
	require.Equal(t, uint64(3), row.FinalSequence)
	require.Equal(t, vault.MembershipMember, row.Membership)
	require.Equal(t, []string{event(audit.EventTypeVaultVersionFinal, joining.p2.Hash(), joining.vaultID)},
		live.events(t))
}

// A joining node makes final only a proposal its managers accepted: another
// proposal on the same lineage, accepted by all its participants, is refused
// and the vault stays as it was.
func TestANewcomerJoinsOnlyThroughAProposalItsManagersAccepted(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	joining := live.newcomerVault(t)

	undecided := successor(t, joining.v2b, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{joining.w.id: joining.n})
	live.newcomerProposal(t, undecided, live.entry(t, joining.v1), live.entry(t, joining.v2b))

	entry := live.entry(t, undecided)
	live.refused(t, joining.vaultID, func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (
		vaultservice.ChainOutcome, error,
	) {
		return vaultservice.MakeFinal(ctx, unit, m, entry)
	})
}

// The lineage a joining node stored is verified again when its proposal
// becomes final: an entry whose bytes changed in storage refuses finality.
func TestANewcomerLineageIsReverifiedAtFinality(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	joining := live.newcomerVault(t)

	altered := live.entry(t, joining.v1)
	altered.Acceptances[0].Acceptance.IdentitySignature[0] ^= 0xff

	_, err := live.owner.Client(t.Context()).Exec(t.Context(),
		`UPDATE vault_versions SET entry_canonical = $1 WHERE vault_hash = $2`, altered.Canonical(), joining.v1.Hash())
	require.NoError(t, err)

	entry := live.entry(t, joining.p2)
	live.refused(t, joining.vaultID, func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (
		vaultservice.ChainOutcome, error,
	) {
		return vaultservice.MakeFinal(ctx, unit, m, entry)
	})
	require.Equal(t, vault.StateJoining, live.vault(t, joining.vaultID).State)
}

// When a version becomes final, every other version on the same previous
// version is withdrawn for that reason; a withdrawal leaves an audit link
// only for a version this node decided, and an undecided sibling invited
// again is refused as a fork below the chain.
func TestASiblingIsWithdrawnWhenAVersionBecomesFinal(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)

	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	decided := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	undecided := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.invited(t, final)
	live.managersAccept(t, live.invited(t, decided))
	live.invited(t, undecided)

	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	for _, version := range live.memory(t, vlt.vaultID).Versions {
		if version.VaultHash == final.Hash() {
			continue
		}

		require.Equal(t, vault.VersionStatusWithdrawn, version.Status)
		require.Equal(t, null.From(vault.WithdrawalCauseSiblingFinal), version.WithdrawalCause)
	}

	require.Equal(t, []string{
		event(audit.EventTypeVaultVersionWithdrawn, decided.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultVersionFinal, final.Hash(), vlt.vaultID),
	}, live.events(t))

	// The undecided sibling's invitation, delivered again, continues an
	// earlier version of the chain; the decided one is still answered with
	// its decision.
	again := live.invite(t, undecided)
	require.Equal(t, vault.HandlingRefused, again.Handling)
	require.Equal(t, vault.ReasonForkBelow, again.Reason)
	require.Equal(t, vault.HandlingAnsweredStored, live.invite(t, decided).Handling)
}

// removingVault is a member vault with a stored version removing this node
// that its managers confirmed, a lineage held for the vault and a sibling:
// everything a version removing this node settles when it becomes final.
func (l *chainLive) removingVault(t *testing.T) (memberVault, artifacts.VaultManifest) {
	t.Helper()

	vlt := l.memberVault(t)
	removing := successor(t, vlt.first, l.now, map[uuid.UUID]chainHolder{vlt.a.id: l.holder(t)})
	sibling := successor(t, vlt.first, l.now, map[uuid.UUID]chainHolder{vlt.c.id: l.holder(t)})

	l.stored(t, removing, vault.VersionStatusRemovalOffer)
	l.invited(t, sibling)

	l.seed(t, vlt.vaultID, func(ctx context.Context) error {
		versions := postgres.NewVaultVersionRepo(l.owner)

		recorded, err := versions.InsertRemovalRecord(ctx, vlt.vaultID, vault.RemovalRecord{
			PreviousVaultHash: vlt.first.Hash(), RemovingVaultHash: removing.Hash(), RecordedAt: l.now,
		})
		require.True(t, recorded)

		if err != nil {
			return err
		}

		return versions.HoldLineage(ctx, vlt.vaultID, []artifacts.LineageEntry{l.entry(t, vlt.first)}, l.now)
	})

	return vlt, removing
}

// A version that leaves this node out of the vault removes it like any other
// holder, and the node gives up its seat in the same change; the managers'
// confirmation of that version and the lineage held for the vault are
// settled with it.
func TestAVersionRemovingThisNodeLeavesItReplaced(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, removing := live.removingVault(t)

	require.NoError(t, live.makeFinal(t, live.entry(t, removing)))

	row := live.vault(t, vlt.vaultID)
	require.Equal(t, vault.MembershipReplaced, row.Membership)
	require.Equal(t, uint64(1), row.FinalSequence)

	memory := live.memory(t, vlt.vaultID)
	require.Equal(t, []ids.SignerID{vlt.a.signerID()}, removedIDs(memory))
	require.Empty(t, memory.Removals)

	_, held, err := postgres.NewVaultVersionRepo(live.owner).HeldLineage(t.Context(), vlt.vaultID)
	require.NoError(t, err)
	require.False(t, held, "the lineage held for the vault was kept")

	require.Equal(t, []string{
		event(audit.EventTypeVaultReplaced, removing.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultVersionFinal, removing.Hash(), vlt.vaultID),
	}, live.events(t))
}

// An account of a vault that removed this node stays active on the version
// it stands on: giving up the seat leaves the node's rows of the vault's
// accounts as they were, and the node keeps signing with its share.
func TestAnAccountOfAReplacedVaultStaysActive(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, removing := live.removingVault(t)
	accountID := live.accountsOn(t, vlt.vaultID, vlt.first.Hash(), 1)[0]

	accounts := postgres.NewAccountRepo(live.owner)
	before, found, err := accounts.GetByAccountID(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found)

	require.NoError(t, live.makeFinal(t, live.entry(t, removing)))
	require.Equal(t, vault.MembershipReplaced, live.vault(t, vlt.vaultID).Membership)

	after, found, err := accounts.GetByAccountID(t.Context(), accountID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, account.StateActive, after.State)
	require.Equal(t, before, after, "giving up the seat changed the account's row")
}

// failingFinality appends for real and then fails the link that records a
// version's finality: the last thing a finality writes.
type failingFinality struct{ inner vaultservice.AuditAppender }

func (f failingFinality) Append(
	ctx context.Context, subject audit.Subject, kind audit.EventType, payload string, at time.Time,
) (*audit.Event, error) {
	appended, err := f.inner.Append(ctx, subject, kind, payload, at)
	if err != nil || kind != audit.EventTypeVaultVersionFinal {
		return appended, err
	}

	return nil, errTestDouble
}

// A failure at the very end of a finality leaves everything as it was: the
// version, the chain, the participants, the seat, the sibling, the
// managers' confirmation, the held lineage and the audit chain.
func TestAFailureLateInFinalityLeavesEverythingAsItWas(t *testing.T) {
	t.Parallel()

	live := newChainLive(t, withAuditor(func(inner vaultservice.AuditAppender) vaultservice.AuditAppender {
		return failingFinality{inner: inner}
	}))
	vlt, removing := live.removingVault(t)
	before := live.snapshot(t)

	require.ErrorIs(t, live.makeFinal(t, live.entry(t, removing)), errTestDouble)

	require.Equal(t, before, live.snapshot(t))
	require.Equal(t, vault.MembershipMember, live.vault(t, vlt.vaultID).Membership)
}

// withdrawal is a member vault with a stored version, for withdrawing it.
func (l *chainLive) withdrawal(t *testing.T) (memberVault, artifacts.VaultManifest) {
	t.Helper()

	vlt := l.memberVault(t)
	version := successor(t, vlt.first, l.now, map[uuid.UUID]chainHolder{vlt.c.id: l.holder(t)})
	l.invited(t, version)

	return vlt, version
}

// A stored version is withdrawn for the cause; the audit link that records it
// exists only when the node decided on the version, and withdrawing it again
// changes nothing.
func TestAWithdrawnVersionIsRecordedOnceAndOnlyWhenDecided(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, undecided := live.withdrawal(t)

	decided := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.managersAccept(t, live.invited(t, decided))

	removing := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	live.stored(t, removing, vault.VersionStatusRemovalOffer)
	live.seed(t, vlt.vaultID, func(ctx context.Context) error {
		_, err := postgres.NewVaultVersionRepo(live.owner).InsertRemovalRecord(ctx, vlt.vaultID, vault.RemovalRecord{
			PreviousVaultHash: vlt.first.Hash(), RemovingVaultHash: removing.Hash(), RecordedAt: live.now,
		})

		return err
	})

	require.NoError(t, live.withdraw(t, undecided, vault.WithdrawalCauseSiblingFinal))
	require.NoError(t, live.withdraw(t, decided, vault.WithdrawalCauseRejected))
	require.NoError(t, live.withdraw(t, removing, vault.WithdrawalCauseRejected))
	require.Empty(t, live.memory(t, vlt.vaultID).Removals, "the removal record of a withdrawn version was kept")

	before := live.snapshot(t)
	require.NoError(t, live.withdraw(t, decided, vault.WithdrawalCauseRejected))
	require.Equal(t, before, live.snapshot(t), "withdrawing a withdrawn version changed something")

	causes := map[string]null.Null[vault.WithdrawalCause]{}
	for _, version := range live.memory(t, vlt.vaultID).Versions {
		require.Equal(t, vault.VersionStatusWithdrawn, version.Status)
		causes[version.VaultHash] = version.WithdrawalCause
	}

	require.Equal(t, map[string]null.Null[vault.WithdrawalCause]{
		undecided.Hash(): null.From(vault.WithdrawalCauseSiblingFinal),
		decided.Hash():   null.From(vault.WithdrawalCauseRejected),
		removing.Hash():  null.From(vault.WithdrawalCauseRejected),
	}, causes)
	require.Equal(t, []string{
		event(audit.EventTypeVaultVersionWithdrawn, decided.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultVersionWithdrawn, removing.Hash(), vlt.vaultID),
	}, live.events(t))
}

// Only a stored version that can still be decided is withdrawn, and only for
// a participant's rejection or a sibling's finality: the node's own rejection
// withdraws its version itself. Each subtest builds its own vault, with a
// version waiting to be withdrawn and a final sibling of it.
func TestWithdrawRefusesWhatCannotBeWithdrawn(t *testing.T) {
	t.Parallel()

	type (
		withdrawing struct {
			vlt            memberVault
			version, final artifacts.VaultManifest
		}
		attempt struct {
			hash  string
			cause vault.WithdrawalCause
		}
	)

	for name, attemptOf := range map[string]func(withdrawing) attempt{
		"a final version": func(w withdrawing) attempt {
			return attempt{w.final.Hash(), vault.WithdrawalCauseRejected}
		},
		"a version never stored": func(withdrawing) attempt {
			return attempt{hashOf("never stored"), vault.WithdrawalCauseRejected}
		},
		"the first version": func(w withdrawing) attempt {
			return attempt{w.vlt.first.Hash(), vault.WithdrawalCauseRejected}
		},
		"for the node's rejection": func(w withdrawing) attempt {
			return attempt{w.version.Hash(), vault.WithdrawalCauseOwnRejection}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			vlt, version := live.withdrawal(t)

			final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
			require.NoError(t, live.makeFinal(t, live.entry(t, final)))

			tried := attemptOf(withdrawing{vlt: vlt, version: version, final: final})

			live.refused(t, vlt.vaultID, func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (
				vaultservice.ChainOutcome, error,
			) {
				return vaultservice.Withdraw(ctx, unit, m, tried.hash, tried.cause)
			})
		})
	}
}

// A withdrawal in a vault this node is joining, whose managers decided
// nothing, names no vault in the audit chain, so the vault row stays
// deletable; the link carries the node's own rejection.
func TestAWithdrawalInAnUndecidedJoiningVaultNamesNoVault(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	x, y, z := live.holder(t), live.holder(t), live.holder(t)
	root := live.firstVersion(t, x, y, z)
	proposal := successor(t, root, live.now, map[uuid.UUID]chainHolder{z.id: live.self})
	vaultID := live.joiningVault(t, root)
	invitation := live.newcomerProposal(t, proposal)

	rejection := []byte("the node's rejection of " + invitation.VaultHash)
	invitation.NodeRejection = &vault.StoredAcceptance{
		ArtifactBytes: rejection, ArtifactHash: hashOf(string(rejection)), DecidedAt: live.now,
	}
	live.seed(t, vaultID, func(ctx context.Context) error {
		_, err := postgres.NewVaultVersionRepo(live.owner).SetNodeRejection(ctx, invitation)

		return err
	})

	require.NoError(t, live.withdraw(t, proposal, vault.WithdrawalCauseRejected))

	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, proposal.Hash()))
	require.Equal(t, []string{event(audit.EventTypeVaultVersionWithdrawn, hashOf(string(rejection)), ids.VaultID{})},
		live.events(t))
}

// A conflict is recorded only against an own final version at the
// conflicting version's depth. One deeper than the node's current final
// version there is none: the holders the version removed are removed, and no
// conflict is recorded or reported.
func TestAConflictNeedsAnOwnFinalVersionAtThatDepth(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)

	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	live.stored(t, next, vault.VersionStatusWithdrawn)

	require.NoError(t, live.recordConflict(t, live.entry(t, next)))

	memory := live.memory(t, vlt.vaultID)
	require.Empty(t, memory.Conflicts)
	require.Equal(t, []ids.SignerID{vlt.c.signerID()}, removedIDs(memory))
	require.Zero(t, live.vault(t, vlt.vaultID).FinalSequence)
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, next.Hash()))
	require.Empty(t, live.reporter.calls())
	require.Empty(t, live.events(t))
}

// A conflict is reported only once the unit that recorded it committed:
// when the reporter is called, the conflict can already be read from outside
// that unit. It is reported once, when it is first recorded; the holders the
// conflicting version removed are removed, and this node, not among them,
// keeps its seat.
func TestAConflictIsReportedOnceAfterItsUnitCommitted(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	conflicting := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.stored(t, conflicting, vault.VersionStatusWithdrawn)
	entry := live.entry(t, conflicting)

	var committedAtReport []vault.VaultConflict

	live.reporter.onCall = func(ids.VaultID, vault.Conflict) {
		var err error

		committedAtReport, err = postgres.NewVaultVersionRepo(live.owner).Conflicts(context.WithoutCancel(t.Context()))
		require.NoError(t, err)
	}

	require.NoError(t, live.recordConflict(t, entry))

	require.Len(t, committedAtReport, 1, "the conflict was reported before its unit committed")
	require.Equal(t, conflicting.Hash(), committedAtReport[0].Conflict.ConflictingVaultHash)
	require.Equal(t, map[string]vault.ChainChange{conflicting.Hash(): vault.ChainChangeConflictRecorded},
		live.changed())
	require.False(t, live.outcome.Replaced)
	require.Len(t, live.outcome.Reports, 1)

	reports := live.reporter.calls()
	require.Len(t, reports, 1)
	require.Equal(t, vlt.vaultID, reports[0].VaultID)
	require.Equal(t, final.Hash(), reports[0].Conflict.OwnVaultHash)
	require.Equal(t, entry.Canonical(), reports[0].Conflict.Conflicting.Canonical())

	live.reporter.onCall = nil
	require.NoError(t, live.recordConflict(t, entry))
	require.Len(t, live.reporter.calls(), 1, "a conflict recorded already was reported again")
	require.Equal(t, map[string]vault.ChainChange{conflicting.Hash(): vault.ChainChangeConflictKnown}, live.changed())
	require.Empty(t, live.outcome.Reports)

	memory := live.memory(t, vlt.vaultID)
	require.Equal(t, signerIDs(vlt.b, vlt.c), removedIDs(memory))
	require.Equal(t, uint64(1), live.vault(t, vlt.vaultID).FinalSequence)
	require.Equal(t, vault.MembershipMember, live.vault(t, vlt.vaultID).Membership)
	require.Equal(t, []string{
		event(audit.EventTypeVaultVersionFinal, final.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultConflictRecorded, conflicting.Hash(), vlt.vaultID),
	}, live.events(t))
}

// failingCommit runs the unit for real and then fails it where it would
// commit, so the unit rolls back after everything in it ran.
type failingCommit struct{ inner vaultservice.ChainManager }

func (f failingCommit) DoOutermost(ctx context.Context, fn func(context.Context) error) error {
	return f.inner.DoOutermost(ctx, func(ctx context.Context) error {
		err := fn(ctx)
		if err != nil {
			return err
		}

		return errTestDouble
	})
}

// A unit that fails to commit keeps nothing of what it wrote and reports
// nothing it recorded.
func TestAUnitThatFailsToCommitReportsNothingAndKeepsNothing(t *testing.T) {
	t.Parallel()

	var failing bool

	live := newChainLive(t, withManager(func(inner vaultservice.ChainManager) vaultservice.ChainManager {
		return switchable{inner: inner, failing: &failing}
	}))
	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	conflicting := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.stored(t, conflicting, vault.VersionStatusWithdrawn)
	before := live.snapshot(t)

	failing = true
	require.ErrorIs(t, live.recordConflict(t, live.entry(t, conflicting)), errTestDouble)

	require.Equal(t, before, live.snapshot(t))
	require.Empty(t, live.reporter.calls(), "a conflict of a unit that did not commit was reported")
}

// switchable fails its units' commits once failing is set.
type switchable struct {
	inner   vaultservice.ChainManager
	failing *bool
}

func (s switchable) DoOutermost(ctx context.Context, fn func(context.Context) error) error {
	if *s.failing {
		return failingCommit{inner: s.inner}.DoOutermost(ctx, fn)
	}

	return s.inner.DoOutermost(ctx, fn)
}

// A unit of chain changes is its own: started inside an open transaction it
// is refused before it locks or reads anything, writes nothing and reports
// nothing, and the open transaction is left as it was.
func TestAChainUnitInsideAnOpenTransactionIsRefused(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	conflicting := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.stored(t, conflicting, vault.VersionStatusWithdrawn)
	entry := live.entry(t, conflicting)
	before := live.snapshot(t)

	require.NoError(t, live.workerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, err := vaultservice.RunChain(ctx, live.service, vlt.vaultID,
			func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (vaultservice.ChainOutcome, error) {
				t.Error("a refused unit ran its change")

				return vaultservice.RecordConflict(ctx, unit, m, entry)
			})
		require.ErrorIs(t, err, postgres.ErrNotOutermost)

		return nil
	}))

	require.Equal(t, before, live.snapshot(t))
	require.Empty(t, live.reporter.calls(), "a refused unit reported a conflict")
}

// Two conflicts one fork records count toward the vault's bound as stored
// ones do: with one place left below the bound, the first is recorded and
// reported and the second is answered as past the bound -- its removed
// holders recorded, no row, no report -- and nothing rolls back.
func TestTwoConflictsOfOneForkKeepTheBound(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, firstNewcomer, lineage := live.lineageVault(t)
	require.NoError(t, live.applyLineage(t, lineage...))

	for range vault.MaxConflictsPerVault - 1 {
		earlier := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
		require.NoError(t, live.recordConflict(t, live.entry(t, earlier)))
	}

	forked := live.holder(t)
	fork1 := successor(t, vlt.first, live.now.Add(time.Millisecond), map[uuid.UUID]chainHolder{vlt.b.id: forked})
	fork2 := successor(t, fork1, live.now, map[uuid.UUID]chainHolder{forked.id: live.holder(t)})
	live.stored(t, fork1, vault.VersionStatusWithdrawn)
	live.stored(t, fork2, vault.VersionStatusWithdrawn)
	reported := len(live.reporter.calls())

	require.NoError(t, live.applyLineage(t, live.entry(t, vlt.first), live.entry(t, fork1), live.entry(t, fork2)))

	require.Equal(t, map[string]vault.ChainChange{
		fork1.Hash(): vault.ChainChangeConflictRecorded, fork2.Hash(): vault.ChainChangeConflictAtCap,
	}, live.changed())

	memory := live.memory(t, vlt.vaultID)
	require.Len(t, memory.Conflicts, vault.MaxConflictsPerVault)
	require.Len(t, live.reporter.calls(), reported+1)
	require.Equal(t, signerIDs(vlt.b, vlt.c, firstNewcomer, forked), removedIDs(memory))
	require.Equal(t, vault.MembershipMember, live.vault(t, vlt.vaultID).Membership)
}

// The unit reads the node's memory of the vault only once it holds the
// vault's lock: a unit that has to wait for the lock sees what the holder
// committed before releasing it.
func TestTheUnitReadsTheMemoryUnderTheVaultLock(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})

	hold := make(chan struct{})
	held := make(chan error, 1)
	locked := make(chan struct{})

	var release sync.Once

	t.Cleanup(func() { release.Do(func() { close(hold) }) })

	go func() {
		held <- live.ownerUnit.Do(context.WithoutCancel(t.Context()), func(ctx context.Context) error {
			_, _, err := postgres.NewVaultRepo(live.owner).GetLockByVaultID(ctx, vlt.vaultID)
			if err == nil {
				err = postgres.NewVaultVersionRepo(live.owner).InsertVersion(ctx, live.storedValue(next))
			}

			close(locked)

			if err != nil {
				return err
			}

			<-hold

			return nil
		})
	}()

	<-locked

	seen := make(chan vault.Memory, 1)
	unit := make(chan error, 1)

	go func() {
		unit <- live.change(t, vlt.vaultID,
			func(_ context.Context, _ vaultservice.VaultUnit, m vault.Memory) (vaultservice.ChainOutcome, error) {
				seen <- m

				return vaultservice.ChainOutcome{}, nil
			})
	}()

	require.Eventually(t, func() bool {
		var waiting bool

		// pg_locks shows every backend's waits to every role, which
		// pg_stat_activity's wait columns do not; its database name does.
		err := live.owner.Client(t.Context()).QueryRow(t.Context(), `SELECT EXISTS (
			SELECT 1 FROM pg_locks AS l JOIN pg_stat_activity AS a ON a.pid = l.pid
			WHERE NOT l.granted AND a.datname = current_database())`).Scan(&waiting)

		return err == nil && waiting
	}, 10*time.Second, 10*time.Millisecond, "the unit never waited for the vault lock")

	release.Do(func() { close(hold) })
	require.NoError(t, <-held)
	require.NoError(t, <-unit)

	memory := <-seen
	require.Len(t, memory.Versions, 1, "the unit read the memory before it held the vault lock")
	require.Equal(t, next.Hash(), memory.Versions[0].VaultHash)
}

// A conflicting version whose acceptances do not verify is not stored, and
// removes no one.
func TestAnUnverifiedConflictIsNotStored(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	conflicting := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.stored(t, conflicting, vault.VersionStatusWithdrawn)
	forged := live.entry(t, conflicting)
	forged.Acceptances[1].Acceptance.IdentitySignature[0] ^= 0xff

	live.refused(t, vlt.vaultID, func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (
		vaultservice.ChainOutcome, error,
	) {
		return vaultservice.RecordConflict(ctx, unit, m, forged)
	})
	require.Empty(t, live.reporter.calls())
}

// A vault keeps at most its bound of conflicts; one more is neither recorded
// nor reported.
func TestTheConflictCapStopsReports(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	second, third, fourth := live.holder(t), live.holder(t), live.holder(t)
	first := live.firstVersion(t, live.self, second, third, fourth)
	vaultID := live.acceptedVault(t, first)

	final := successor(t, first, live.now, map[uuid.UUID]chainHolder{fourth.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	for range vault.MaxConflictsPerVault {
		conflicting := successor(t, first, live.now, map[uuid.UUID]chainHolder{second.id: live.holder(t)})
		require.NoError(t, live.recordConflict(t, live.entry(t, conflicting)))
		require.Equal(t, map[string]vault.ChainChange{conflicting.Hash(): vault.ChainChangeConflictRecorded},
			live.changed())
	}

	before := live.snapshot(t)
	events := live.events(t)

	// The one past the bound removes a holder no earlier one did.
	past := successor(t, first, live.now, map[uuid.UUID]chainHolder{third.id: live.holder(t)})
	require.NoError(t, live.recordConflict(t, live.entry(t, past)))
	require.Equal(t, map[string]vault.ChainChange{past.Hash(): vault.ChainChangeConflictAtCap}, live.changed())
	require.Empty(t, live.outcome.Reports)

	memory := live.memory(t, vaultID)
	require.Len(t, memory.Conflicts, vault.MaxConflictsPerVault)
	require.Contains(t, removedIDs(memory), third.signerID(), "the version past the bound removed no one")
	require.Len(t, live.reporter.calls(), vault.MaxConflictsPerVault)
	require.Equal(t, events, live.events(t), "the version past the bound left an audit link")
	require.Equal(t, before["vault_conflicts"], live.snapshot(t)["vault_conflicts"])
	require.Equal(t, vault.MembershipMember, live.vault(t, vaultID).Membership)

	recorded := 0

	for _, line := range events {
		if strings.HasPrefix(line, string(audit.EventTypeVaultConflictRecorded)+" ") {
			recorded++
		}
	}

	require.Equal(t, vault.MaxConflictsPerVault, recorded)
}

// A version accepted by all its participants that removed this node leaves
// the node replaced even when it can never become final for the node: here
// the node rejected it at its deadline, and the holders it kept completed it
// all the same. The node records itself as removed and gives up its seat in
// the same change, with one audit link; no conflict is recorded and the
// chain does not move. The same evidence again is refused: the node records
// nothing about the vault after the version that replaced it.
func TestARemovingVersionWithdrawnForTheNodeStillReplacesIt(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	removing := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	live.nodeRejects(t, live.invited(t, removing))
	entry := live.entry(t, removing)

	require.NoError(t, live.makeFinal(t, entry))

	require.Equal(t, map[string]vault.ChainChange{removing.Hash(): vault.ChainChangeRemovedOnly}, live.changed())
	require.True(t, live.outcome.Replaced)

	row := live.vault(t, vlt.vaultID)
	require.Equal(t, vault.MembershipReplaced, row.Membership)
	require.Zero(t, row.FinalSequence)

	memory := live.memory(t, vlt.vaultID)
	require.Equal(t, []ids.SignerID{vlt.a.signerID()}, removedIDs(memory))
	require.Empty(t, memory.Conflicts)
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, removing.Hash()))
	require.Equal(t, []string{event(audit.EventTypeVaultReplaced, removing.Hash(), vlt.vaultID)}, live.events(t))
	require.Empty(t, live.reporter.calls())

	live.refused(t, vlt.vaultID, func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (
		vaultservice.ChainOutcome, error,
	) {
		return vaultservice.MakeFinal(ctx, unit, m, entry)
	})
}

// A fork below the node's current version whose versions removed this node
// leaves the node replaced, and the chain where it was. Each forking version
// is at a depth the node's chain holds a final version at, so each is
// recorded as a conflict with it.
func TestAForkThatRemovedThisNodeReplacesIt(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, firstNewcomer, lineage := live.lineageVault(t)
	require.NoError(t, live.applyLineage(t, lineage...))
	before := live.finals(t, vlt.vaultID)

	fork1 := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	fork2 := successor(t, fork1, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})

	require.NoError(t, live.applyLineage(t, live.entry(t, vlt.first), live.entry(t, fork1), live.entry(t, fork2)))

	require.True(t, live.outcome.Replaced)
	require.Equal(t, map[string]vault.ChainChange{
		fork1.Hash(): vault.ChainChangeConflictRecorded, fork2.Hash(): vault.ChainChangeConflictRecorded,
	}, live.changed())

	row := live.vault(t, vlt.vaultID)
	require.Equal(t, vault.MembershipReplaced, row.Membership)
	require.Equal(t, uint64(2), row.FinalSequence)
	require.Equal(t, before, live.finals(t, vlt.vaultID))

	memory := live.memory(t, vlt.vaultID)
	require.Equal(t, signerIDs(vlt.a, vlt.b, vlt.c, firstNewcomer), removedIDs(memory))
	require.ElementsMatch(t, []string{fork1.Hash(), fork2.Hash()}, conflictingHashes(memory))
	require.Len(t, live.reporter.calls(), 2)

	events := live.events(t)
	require.ElementsMatch(t, []string{
		event(audit.EventTypeVaultConflictRecorded, fork1.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultReplaced, fork2.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultConflictRecorded, fork2.Hash(), vlt.vaultID),
	}, events[len(events)-3:])
	require.Len(t, events, 5, "a fork left more than its conflicts and the one link of the seat given up")
}

// A conflict with the node's own final version whose conflicting version
// removed this node records and reports the conflict and leaves the node
// replaced, in one change.
func TestAConflictThatRemovedThisNodeReplacesIt(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	conflicting := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	live.stored(t, conflicting, vault.VersionStatusWithdrawn)

	require.NoError(t, live.recordConflict(t, live.entry(t, conflicting)))

	require.True(t, live.outcome.Replaced)
	require.Equal(t, map[string]vault.ChainChange{conflicting.Hash(): vault.ChainChangeConflictRecorded},
		live.changed())
	require.Equal(t, vault.MembershipReplaced, live.vault(t, vlt.vaultID).Membership)
	require.Len(t, live.memory(t, vlt.vaultID).Conflicts, 1)
	require.Len(t, live.reporter.calls(), 1)
	require.Equal(t, []string{
		event(audit.EventTypeVaultVersionFinal, final.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultReplaced, conflicting.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultConflictRecorded, conflicting.Hash(), vlt.vaultID),
	}, live.events(t))
}

// attachedLink is a session link that hands every frame the attach pass
// waits to send to the test.
type attachedLink struct{ frames chan pairing.SignerFrame }

func (l attachedLink) link() workersannouncementresponder.Link {
	return workersannouncementresponder.Link{
		Send: func(pairing.SignerFrame) bool { return false },
		Await: func(ctx context.Context, frame pairing.SignerFrame) bool {
			select {
			case l.frames <- frame:
				return true
			case <-ctx.Done():
				return false
			}
		},
		Directory: nil,
	}
}

// A conflict recorded while no session is attached is still recorded, and
// the next session that attaches reports it.
func TestAStoredConflictIsReportedByTheNextSession(t *testing.T) {
	t.Parallel()

	var plane *workersannouncementresponder.VaultPlane

	live := newChainLive(t, func(live *chainLive) {
		plane = workersannouncementresponder.NewVaultPlane(postgres.NewVaultVersionRepo(live.worker),
			func() time.Time { return live.now })
		live.reportTo = plane
	})

	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))

	conflicting := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.stored(t, conflicting, vault.VersionStatusWithdrawn)
	require.NoError(t, live.recordConflict(t, live.entry(t, conflicting)))
	require.Len(t, live.memory(t, vlt.vaultID).Conflicts, 1)

	session := attachedLink{frames: make(chan pairing.SignerFrame)}
	attachment := plane.Attach(t.Context(), session.link())

	defer attachment.Withdraw()

	select {
	case frame := <-session.frames:
		require.Equal(t, pairing.SignerFrameVaultConflictReport, frame.Kind)
		require.Equal(t, final.Canonical(), frame.ConflictReport.Own.ManifestCanonical)
		require.Equal(t, conflicting.Canonical(), frame.ConflictReport.Conflicting.ManifestCanonical)
		require.Len(t, frame.ConflictReport.Conflicting.Acceptances, len(conflicting.Participants))
	case <-time.After(10 * time.Second):
		t.Fatal("the next session did not report the stored conflict")
	}
}

// lineageVault is a member vault with versions 1 and 2 built on its first
// version, not yet final: h1 takes c's seat, then h2 takes h1's.
func (l *chainLive) lineageVault(t *testing.T) (memberVault, chainHolder, []artifacts.LineageEntry) {
	t.Helper()

	vlt := l.memberVault(t)
	h1 := l.holder(t)
	v1 := successor(t, vlt.first, l.now, map[uuid.UUID]chainHolder{vlt.c.id: h1})
	v2 := successor(t, v1, l.now, map[uuid.UUID]chainHolder{h1.id: l.holder(t)})

	return vlt, h1, []artifacts.LineageEntry{l.entry(t, vlt.first), l.entry(t, v1), l.entry(t, v2)}
}

// A lineage that is a shorter start of the node's chain changes nothing.
func TestALineagePrefixReplayChangesNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, _, lineage := live.lineageVault(t)
	require.NoError(t, live.applyLineage(t, lineage...))
	before := live.snapshot(t)

	require.NoError(t, live.applyLineage(t, lineage[:2]...))
	require.NoError(t, live.applyLineage(t, lineage[:1]...))

	require.Equal(t, before, live.snapshot(t))
	require.Equal(t, uint64(2), live.vault(t, vlt.vaultID).FinalSequence)
}

// A lineage equal to the node's chain changes nothing.
func TestALineageEqualToTheChainChangesNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	_, _, lineage := live.lineageVault(t)
	require.NoError(t, live.applyLineage(t, lineage...))
	before := live.snapshot(t)

	require.NoError(t, live.applyLineage(t, lineage...))

	require.Equal(t, before, live.snapshot(t))
}

// A lineage that extends the node's chain makes each later version final in
// order.
func TestALineageThatExtendsTheChainIsAppliedInOrder(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, firstNewcomer, lineage := live.lineageVault(t)

	require.NoError(t, live.applyLineage(t, lineage...))

	require.Equal(t, map[uint64]string{1: lineage[1].Manifest.Hash(), 2: lineage[2].Manifest.Hash()},
		live.finals(t, vlt.vaultID))
	require.Equal(t, uint64(2), live.vault(t, vlt.vaultID).FinalSequence)
	require.Equal(t, signerIDs(vlt.c, firstNewcomer), removedIDs(live.memory(t, vlt.vaultID)))
	require.Equal(t, []string{
		event(audit.EventTypeVaultVersionFinal, lineage[1].Manifest.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultVersionFinal, lineage[2].Manifest.Hash(), vlt.vaultID),
	}, live.events(t))
}

// Applying a lineage stops at the first version that cannot become final: a
// version withdrawn for the node is recorded instead, and the versions after
// it, which no longer follow the node's chain, are not made final.
func TestALineageStopsAtAVersionWithdrawnForTheNode(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, _, lineage := live.lineageVault(t)
	live.stored(t, lineage[1].Manifest, vault.VersionStatusWithdrawn)

	require.NoError(t, live.applyLineage(t, lineage...))

	require.Empty(t, live.finals(t, vlt.vaultID))
	require.Zero(t, live.vault(t, vlt.vaultID).FinalSequence)
	require.Empty(t, live.status(t, lineage[2].Manifest.Hash()))
	require.Equal(t, []ids.SignerID{vlt.c.signerID()}, removedIDs(live.memory(t, vlt.vaultID)))
	require.Empty(t, live.events(t))
}

// A lineage that forks below the node's current final version never moves
// the node's chain: the holders every forking version removed are removed,
// and each forking version at a depth the chain holds a final version at --
// withdrawn for the node or never stored -- is recorded as a conflict.
func TestAForkBelowTheCurrentVersionNeverMovesTheNode(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, firstNewcomer, lineage := live.lineageVault(t)
	require.NoError(t, live.applyLineage(t, lineage...))

	forked := live.holder(t)
	fork1 := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: forked})
	fork2 := successor(t, fork1, live.now, map[uuid.UUID]chainHolder{forked.id: live.holder(t)})
	live.stored(t, fork1, vault.VersionStatusWithdrawn)
	before := live.finals(t, vlt.vaultID)

	require.NoError(t, live.applyLineage(t, live.entry(t, vlt.first), live.entry(t, fork1), live.entry(t, fork2)))

	require.Equal(t, before, live.finals(t, vlt.vaultID))
	require.Equal(t, uint64(2), live.vault(t, vlt.vaultID).FinalSequence)
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, fork1.Hash()))
	require.Empty(t, live.status(t, fork2.Hash()))

	memory := live.memory(t, vlt.vaultID)
	require.Equal(t, signerIDs(vlt.b, vlt.c, firstNewcomer, forked), removedIDs(memory))
	require.Equal(t, vault.MembershipMember, live.vault(t, vlt.vaultID).Membership,
		"a fork that removed other holders gave up this node's seat")
	require.False(t, live.outcome.Replaced)
	require.ElementsMatch(t, []string{
		lineage[1].Manifest.Hash() + " " + fork1.Hash(), lineage[2].Manifest.Hash() + " " + fork2.Hash(),
	}, conflictPairs(memory))
	require.Len(t, live.reporter.calls(), 2)
}

// conflictingHashes is the conflicting version of every conflict the memory
// holds.
func conflictingHashes(memory vault.Memory) []string {
	hashes := make([]string, 0, len(memory.Conflicts))
	for _, recorded := range memory.Conflicts {
		hashes = append(hashes, recorded.ConflictingVaultHash)
	}

	return hashes
}

// conflictPairs is every conflict the memory holds as its own version and
// the conflicting one.
func conflictPairs(memory vault.Memory) []string {
	pairs := make([]string, 0, len(memory.Conflicts))
	for _, recorded := range memory.Conflicts {
		pairs = append(pairs, recorded.OwnVaultHash+" "+recorded.ConflictingVaultHash)
	}

	return pairs
}

// A lineage that does not verify changes nothing, even where it forks.
func TestAnUnverifiedLineageChangesNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt, _, lineage := live.lineageVault(t)
	require.NoError(t, live.applyLineage(t, lineage...))

	fork := live.entry(t, successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)}))
	fork.Acceptances[0].Acceptance.IdentitySignature[0] ^= 0xff

	live.refused(t, vlt.vaultID, func(ctx context.Context, unit vaultservice.VaultUnit, m vault.Memory) (
		vaultservice.ChainOutcome, error,
	) {
		return vaultservice.ApplyMemberLineage(ctx, unit, m,
			[]artifacts.LineageEntry{live.entry(t, vlt.first), fork})
	})
}

// A lineage that does not start at the node's first version changes nothing.
func TestAnUnanchoredLineageIsDropped(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)

	other := live.firstVersion(t, live.holder(t), live.holder(t), live.holder(t))
	other.VaultID = vlt.first.VaultID
	require.NoError(t, other.Validate())

	next := successor(t, other, live.now, map[uuid.UUID]chainHolder{other.Participants[0].SignerID: live.holder(t)})
	before := live.snapshot(t)

	require.NoError(t, live.applyLineage(t, live.entry(t, other), live.entry(t, next)))

	require.Equal(t, before, live.snapshot(t))
}

// A lineage for a vault in which the node has no final version of its own --
// an invitation not accepted, or a vault it is still joining -- changes
// nothing. Each subtest builds its own node holding both vaults.
func TestALineageOnAVaultWithoutAFinalVersionIsDropped(t *testing.T) {
	t.Parallel()

	withoutAFinal := func(t *testing.T) (*chainLive, map[string][]artifacts.LineageEntry) {
		t.Helper()

		live := newChainLive(t)
		second, third := live.holder(t), live.holder(t)

		invited := live.firstVersion(t, live.self, second, third)
		stored, err := vault.NewVault(vault.Params{
			VaultID: ids.VaultID(invited.VaultID), Manifest: invited,
			ExpiresAt: time.UnixMilli(invited.ExpiresAtUnixMs).UTC(),
		}, live.now.Add(-time.Minute))
		require.NoError(t, err)

		inserted, err := postgres.NewVaultRepo(live.owner).Insert(t.Context(), stored)
		require.NoError(t, err)
		require.True(t, inserted)

		joining := live.newcomerVault(t)

		return live, map[string][]artifacts.LineageEntry{
			"an invitation not accepted": {
				live.entry(t, invited),
				live.entry(t, successor(t, invited, live.now, map[uuid.UUID]chainHolder{third.id: live.holder(t)})),
			},
			"a vault being joined": {live.entry(t, joining.v0), live.entry(t, joining.v1), live.entry(t, joining.v2b)},
		}
	}

	for _, name := range []string{"an invitation not accepted", "a vault being joined"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live, lineages := withoutAFinal(t)
			lineage, named := lineages[name]
			require.True(t, named)

			before := live.snapshot(t)

			require.NoError(t, live.applyLineage(t, lineage...))
			require.Equal(t, before, live.snapshot(t))
		})
	}
}
