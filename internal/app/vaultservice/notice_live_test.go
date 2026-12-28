package vaultservice_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// A hub's notice of where a version stands is only a carrier: what the node
// acts on is the participants' signed decisions inside it, verified here
// against the version itself. These tests send notices through the signer
// process's own role and read back what changed.

// ── sending notices ──────────────────────────────────────────────────────

func (l *chainLive) notify(
	t *testing.T, manifest artifacts.VaultManifest, outcome pairing.NoticeOutcome,
	decisions ...pairing.SignedVaultDecision,
) vault.Handled {
	t.Helper()

	handled, err := l.service.Notice(t.Context(), pairing.VaultNotice{
		ManifestCanonical: manifest.Canonical(), Outcome: outcome, Decisions: decisions,
	})
	require.NoError(t, err)

	return handled
}

// decided is a holder's own signed decision on a version, as a notice
// carries it.
func (l *chainLive) decided(
	t *testing.T, holder chainHolder, manifest artifacts.VaultManifest, decision artifacts.Decision,
) pairing.SignedVaultDecision {
	t.Helper()

	return carried(t, holder, manifest.Hash(), decision, l.now)
}

// acceptedBy is each holder's acceptance of the version, in the order given.
func (l *chainLive) acceptedBy(
	t *testing.T, manifest artifacts.VaultManifest, holders ...chainHolder,
) []pairing.SignedVaultDecision {
	t.Helper()

	decisions := make([]pairing.SignedVaultDecision, 0, len(holders))
	for _, holder := range holders {
		decisions = append(decisions, l.decided(t, holder, manifest, artifacts.DecisionAccepted))
	}

	return decisions
}

// acceptedByAll is every participant's acceptance of the version, ascending
// by signer id.
func (l *chainLive) acceptedByAll(t *testing.T, manifest artifacts.VaultManifest) []pairing.SignedVaultDecision {
	t.Helper()

	holders := make([]chainHolder, 0, len(manifest.Participants))
	for _, participant := range manifest.Participants {
		holders = append(holders, l.holders[participant.SignerID])
	}

	return l.acceptedBy(t, manifest, holders...)
}

// fabricatedBy is a decision in the name of a participant, signed by a key
// the version does not record for it and carried with that key.
func (l *chainLive) fabricatedBy(
	t *testing.T, signer uuid.UUID, manifest artifacts.VaultManifest, decision artifacts.Decision,
) pairing.SignedVaultDecision {
	t.Helper()

	forged := newChainHolder(t)
	forged.id = signer

	return carried(t, forged, manifest.Hash(), decision, l.now)
}

// carried is a decision signed with the holder's key in its id, carried with
// its public key.
func carried(
	t *testing.T, holder chainHolder, vaultHash string, decision artifacts.Decision, at time.Time,
) pairing.SignedVaultDecision {
	t.Helper()

	acceptance, err := artifacts.NewVaultAcceptance(holder.private, vaultHash, holder.id, decision, at.UnixMilli())
	require.NoError(t, err)

	return pairing.SignedVaultDecision{
		Acceptance: pairing.SignedArtifact{
			Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
		},
		IdentityPublicKey: holder.public,
	}
}

// eventsOf is the audit chain's events about one vault, oldest first.
func (l *chainLive) eventsOf(t *testing.T, vaultID ids.VaultID) []string {
	t.Helper()

	var events []string

	for _, recorded := range l.events(t) {
		if strings.HasSuffix(recorded, " "+vaultID.String()) {
			events = append(events, recorded)
		}
	}

	return events
}

// changesOf is what a notice did to each version it acted on.
func changesOf(handled vault.Handled) []vault.ChainChange { return handled.Changes }

// unproven is the outcome of a notice whose verified decisions prove nothing.
func unproven() vault.Handled { return vault.DroppedFor(vault.DropReasonUnproven) }

// unplaced is the outcome of a notice about a version the outcome changes
// nothing for.
func unplaced() vault.Handled { return vault.DroppedFor(vault.DropReasonUnplaced) }

// requireNothingChanged sends a notice and checks that it wrote nothing and
// reported nothing, and asked for the vault's lineage only when that is what
// it answered.
func (l *chainLive) requireNothingChanged(
	t *testing.T, want vault.Handled, manifest artifacts.VaultManifest, outcome pairing.NoticeOutcome,
	decisions ...pairing.SignedVaultDecision,
) {
	t.Helper()

	before := l.snapshot(t)
	reports, requests := len(l.reporter.calls()), len(l.requester.calls())

	require.Equal(t, want, l.notify(t, manifest, outcome, decisions...))
	require.Equal(t, before, l.snapshot(t), "the notice wrote something")
	require.Len(t, l.reporter.calls(), reports, "the notice reported a conflict")

	if want.Handling == vault.HandlingLineageRequested {
		requests++
	}

	require.Len(t, l.requester.calls(), requests, "the notice asked for a lineage, or did not ask")
}

// next is the version after the vault's first in which c gives its seat to a
// new holder d.
func (l *chainLive) nextOf(t *testing.T, vlt memberVault) (artifacts.VaultManifest, chainHolder) {
	t.Helper()

	taker := l.holder(t)

	return successor(t, vlt.first, l.now, map[uuid.UUID]chainHolder{vlt.c.id: taker}), taker
}

// ── accepted by all ──────────────────────────────────────────────────────

// A version every participant accepted, as the node verified, is final: the
// chain reaches it, its replaced holder is removed and its finality is
// audited. The deadline does not matter: by the node's clock it has passed.
func TestAVersionAcceptedByAllBecomesFinal(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	live.invited(t, next)

	live.now = live.now.Add(2 * time.Hour)

	handled := live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
	require.Equal(t, vault.HandlingNoticeApplied, handled.Handling)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, changesOf(handled))
	require.False(t, handled.Replaced)
	require.True(t, handled.Quiet())

	require.Equal(t, vault.VersionStatusFinal, live.status(t, next.Hash()))
	require.Equal(t, uint64(1), live.vault(t, vlt.vaultID).FinalSequence)

	memory := live.memory(t, vlt.vaultID)
	require.Equal(t, []ids.SignerID{vlt.c.signerID()}, removedIDs(memory))
	require.Equal(t, signerIDs(vlt.a, vlt.b, taker), chainKnown(memory)[next.Hash()])
	require.Equal(t, []string{event(audit.EventTypeVaultVersionFinal, next.Hash(), vlt.vaultID)}, live.events(t))
	require.Empty(t, live.requester.calls())
}

// Decisions the node cannot verify as a participant's own decision on this
// very version -- signed by another key, by a holder who is not a
// participant under its own valid key, on another version, altered, carried
// with another participant's key or the participant's encryption key,
// undecodable, or one participant's twice -- prove nothing, whatever outcome they are placed
// beside.
//
// Each subtest builds its own vault, whose next version, in which c gives
// its seat to taker, is invited.
func TestANoticeWithUnverifiableDecisionsChangesNothing(t *testing.T) {
	t.Parallel()

	type unverifiable struct {
		live            *chainLive
		vlt             memberVault
		next, other     artifacts.VaultManifest
		taker, outsider chainHolder
	}

	build := func(t *testing.T) unverifiable {
		t.Helper()

		live := newChainLive(t)
		vlt := live.memberVault(t)
		next, taker := live.nextOf(t, vlt)
		live.invited(t, next)

		return unverifiable{
			live: live, vlt: vlt, next: next, taker: taker, outsider: live.holder(t),
			other: successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.c.id: taker}),
		}
	}

	// unchanged is the version still pending, and nothing audited.
	unchanged := func(t *testing.T, u unverifiable) {
		t.Helper()

		require.Equal(t, vault.VersionStatusPending, u.live.status(t, u.next.Hash()))
		require.Empty(t, u.live.events(t))
	}

	for name, third := range map[string]func(*testing.T, unverifiable) pairing.SignedVaultDecision{
		"another key": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			return u.live.fabricatedBy(t, u.taker.id, u.next, artifacts.DecisionAccepted)
		},
		"not a participant": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			return u.live.decided(t, u.outsider, u.next, artifacts.DecisionAccepted)
		},
		"another version": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			return u.live.decided(t, u.taker, u.other, artifacts.DecisionAccepted)
		},
		"an altered one": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			altered := u.live.decided(t, u.taker, u.next, artifacts.DecisionAccepted)
			altered.Acceptance.IdentitySignature = slices.Clone(altered.Acceptance.IdentitySignature)
			altered.Acceptance.IdentitySignature[0] ^= 0xff

			return altered
		},
		"the wrong key": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			borrowed := u.live.decided(t, u.taker, u.next, artifacts.DecisionAccepted)
			borrowed.IdentityPublicKey = u.vlt.b.public

			return borrowed
		},
		"the encryption key": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			sealing := u.live.fabricatedBy(t, u.taker.id, u.next, artifacts.DecisionAccepted)
			sealing.IdentityPublicKey = []byte(u.taker.encryption)

			return sealing
		},
		"an undecodable one": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			undecodable := u.live.decided(t, u.taker, u.next, artifacts.DecisionAccepted)
			undecodable.Acceptance.Canonical = []byte("not a decision")

			return undecodable
		},
		"a participant twice": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			return u.live.decided(t, u.vlt.a, u.next, artifacts.DecisionAccepted)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			u := build(t)
			genuine := u.live.acceptedBy(t, u.next, u.vlt.a, u.vlt.b)

			u.live.requireNothingChanged(t, unproven(), u.next, pairing.NoticeOutcomeAcceptedByAll,
				append(genuine, third(t, u))...)
			unchanged(t, u)
		})
	}

	for name, rejection := range map[string]func(*testing.T, unverifiable) pairing.SignedVaultDecision{
		"another key": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			return u.live.fabricatedBy(t, u.taker.id, u.next, artifacts.DecisionRejected)
		},
		"not a participant": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			return u.live.decided(t, u.outsider, u.next, artifacts.DecisionRejected)
		},
		"another version": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			return u.live.decided(t, u.taker, u.other, artifacts.DecisionRejected)
		},
		"the encryption key": func(t *testing.T, u unverifiable) pairing.SignedVaultDecision {
			t.Helper()

			sealing := u.live.fabricatedBy(t, u.taker.id, u.next, artifacts.DecisionRejected)
			sealing.IdentityPublicKey = []byte(u.taker.encryption)

			return sealing
		},
	} {
		t.Run("a rejection by "+name, func(t *testing.T) {
			t.Parallel()

			u := build(t)
			u.live.managersAccept(t, u.live.invitationOf(t, u.next.Hash()))

			u.live.requireNothingChanged(t, unproven(), u.next, pairing.NoticeOutcomeRejected, rejection(t, u))
			unchanged(t, u)
		})
	}
}

// Acceptances placed in a rejection notice are no rejection: the version the
// managers accepted stays pending and their acceptance stays live.
func TestAnAcceptancePlacedInARejectedNoticeWithdrawsNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	live.managersAccept(t, live.invited(t, next))

	live.requireNothingChanged(t, unproven(), next, pairing.NoticeOutcomeRejected, live.acceptedByAll(t, next)...)

	require.Equal(t, vault.VersionStatusPending, live.status(t, next.Hash()))
	require.Len(t, live.memory(t, vlt.vaultID).LiveAcceptances(), 1)
}

// A rejection placed beside every participant's acceptance does not stop the
// version becoming final, and placed beside an incomplete set it does not
// complete it.
func TestARejectionPlacedInAnAcceptedNoticeIsIgnored(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)

	complete := live.memberVault(t)
	next, _ := live.nextOf(t, complete)
	decisions := append(live.acceptedByAll(t, next), live.decided(t, complete.b, next, artifacts.DecisionRejected))

	handled := live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, decisions...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, changesOf(handled))
	require.Equal(t, vault.VersionStatusFinal, live.status(t, next.Hash()))

	incomplete := live.memberVault(t)
	short, shortTaker := live.nextOf(t, incomplete)
	live.invited(t, short)

	live.requireNothingChanged(t, unproven(), short, pairing.NoticeOutcomeAcceptedByAll,
		append(live.acceptedBy(t, short, incomplete.a, incomplete.b),
			live.decided(t, shortTaker, short, artifacts.DecisionRejected))...)
	require.Equal(t, vault.VersionStatusPending, live.status(t, short.Hash()))
}

// The node sorts the decisions it verified by signer id and keeps one per
// signer: acceptances in any order, each repeated, prove the version
// accepted by all, and the final version keeps one acceptance per
// participant.
func TestUnsortedAcceptancesAreSortedBeforeVerification(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)

	decisions := live.acceptedByAll(t, next)
	slices.Reverse(decisions)
	decisions = append(decisions, live.acceptedByAll(t, next)...)

	handled := live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, decisions...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, changesOf(handled))

	final, ok := live.memory(t, vlt.vaultID).CurrentFinal()
	require.True(t, ok)
	require.Equal(t, next.Hash(), final.VaultHash)
	require.Len(t, final.Entry.Acceptances, len(next.Participants))
	require.NoError(t, final.Entry.VerifyAcceptances())
}

// Every participant's acceptance proves who accepted a version, not that it
// may follow the node's current one: a version the successor conditions
// refuse is not made final.
func TestAnAcceptedByAllThatIsNotAValidSuccessorIsRefused(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)

	tooLong := next
	tooLong.ExpiresAtUnixMs = live.now.Add(31 * 24 * time.Hour).UnixMilli()
	require.NoError(t, tooLong.Validate())
	require.Error(t, artifacts.CheckSuccessor(vlt.first, tooLong))

	live.requireNothingChanged(t, unplaced(), tooLong, pairing.NoticeOutcomeAcceptedByAll,
		live.acceptedByAll(t, tooLong)...)
	require.Equal(t, uint64(0), live.vault(t, vlt.vaultID).FinalSequence)
}

// A notice whose manifest does not decode, or is not a later version the
// node stores -- a first version, or one deeper than a lineage can be --
// leaves no trace, whatever decisions it carries. Each subtest builds its
// own vault and the next version of it.
func TestANoticeOfAnInvalidVersionLeavesNoTrace(t *testing.T) {
	t.Parallel()

	invalid := vault.HandledAs(vault.HandlingRefused)
	invalid.Reason = vault.ReasonManifestInvalid

	tooDeep := func(next artifacts.VaultManifest) artifacts.VaultManifest {
		next.Sequence = vault.MaxSequence + 1

		return next
	}

	for name, notice := range map[string]func(vlt memberVault, next artifacts.VaultManifest) ([]byte, vault.Handled){
		"undecodable": func(memberVault, artifacts.VaultManifest) ([]byte, vault.Handled) {
			return []byte("not a manifest"), vault.DroppedFor(vault.DropReasonUndecodable)
		},
		"a first version": func(vlt memberVault, _ artifacts.VaultManifest) ([]byte, vault.Handled) {
			return vlt.first.Canonical(), invalid
		},
		"beyond the lineage": func(_ memberVault, next artifacts.VaultManifest) ([]byte, vault.Handled) {
			canonical := tooDeep(next).Canonical()

			// The core may refuse such a manifest already when it decodes it.
			_, err := artifacts.DecodeVaultManifest(canonical)
			if err != nil {
				return canonical, vault.DroppedFor(vault.DropReasonUndecodable)
			}

			return canonical, invalid
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			vlt := live.memberVault(t)
			next, _ := live.nextOf(t, vlt)
			canonical, want := notice(vlt, next)

			before := live.snapshot(t)

			for _, outcome := range pairing.NoticeOutcomeValues() {
				handled, err := live.service.Notice(t.Context(), pairing.VaultNotice{
					ManifestCanonical: canonical, Outcome: outcome, Decisions: live.acceptedByAll(t, next),
				})
				require.NoError(t, err)
				require.Equal(t, want, handled, "outcome %s", outcome)
			}

			require.Equal(t, before, live.snapshot(t))
			require.Empty(t, live.requester.calls())
		})
	}
}

// ── rejected ─────────────────────────────────────────────────────────────

// A participant's verified rejection withdraws the version the managers
// accepted, audited as theirs, and their acceptance no longer keeps a
// sibling waiting.
func TestAVerifiedRejectionWithdrawsAndFreesTheSibling(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	live.managersAccept(t, live.invited(t, next))

	sibling := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.Equal(t, vault.HandlingDeferred, live.invite(t, sibling).Handling)

	handled := live.notify(t, next, pairing.NoticeOutcomeRejected,
		live.decided(t, taker, next, artifacts.DecisionRejected))
	require.Equal(t, vault.HandlingNoticeApplied, handled.Handling)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeWithdrawn}, changesOf(handled))

	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, next.Hash()))
	require.Equal(t, []string{event(audit.EventTypeVaultVersionWithdrawn, next.Hash(), vlt.vaultID)}, live.events(t))
	require.Empty(t, live.memory(t, vlt.vaultID).LiveAcceptances())

	require.Equal(t, vault.HandlingStoredPending, live.invite(t, sibling).Handling)
}

// A version a participant's verified rejection withdrew is never made final
// afterwards, even when every participant's acceptance of it arrives: the
// participant revoked one decision with the other, and the node cannot know
// which the hub withholds. It is one deeper than the node's chain, so there
// is no conflict to record, but the holders it removed are removed.
func TestAVersionWithdrawnByARejectionIsNeverMadeFinalLater(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	live.invited(t, next)

	live.notify(t, next, pairing.NoticeOutcomeRejected, live.decided(t, taker, next, artifacts.DecisionRejected))
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, next.Hash()))

	for _, outcome := range []pairing.NoticeOutcome{
		pairing.NoticeOutcomeAcceptedByAll, pairing.NoticeOutcomeExpiredIncomplete,
	} {
		handled := live.notify(t, next, outcome, live.acceptedByAll(t, next)...)
		require.Equal(t, []vault.ChainChange{vault.ChainChangeRemovedOnly}, changesOf(handled))
	}

	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, next.Hash()))
	require.Equal(t, uint64(0), live.vault(t, vlt.vaultID).FinalSequence)
	require.Equal(t, []ids.SignerID{vlt.c.signerID()}, removedIDs(live.memory(t, vlt.vaultID)))
	require.Zero(t, live.rows(t, "vault_conflicts", ""))
	require.Empty(t, live.reporter.calls())
}

// A rejection the node cannot verify does not withdraw the version, and the
// managers' acceptance keeps binding the node.
func TestAnUnverifiedRejectionDoesNotReleaseTheAcceptance(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	live.managersAccept(t, live.invited(t, next))

	live.requireNothingChanged(t, unproven(), next, pairing.NoticeOutcomeRejected,
		live.fabricatedBy(t, taker.id, next, artifacts.DecisionRejected))

	sibling := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.Equal(t, vault.HandlingDeferred, live.invite(t, sibling).Handling)
	require.Equal(t, vault.VersionStatusPending, live.status(t, next.Hash()))
}

// Once a version is final for the node, no decision on it changes anything:
// a participant's later rejection, the acceptances again, an expiry notice.
func TestARejectionAfterFinalityChangesNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	live.invited(t, next)

	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
	require.Equal(t, vault.VersionStatusFinal, live.status(t, next.Hash()))

	unchanged := vault.HandledAs(vault.HandlingNoticeApplied)
	unchanged.Changes = []vault.ChainChange{vault.ChainChangeNothingChanged}

	live.requireNothingChanged(t, unchanged, next, pairing.NoticeOutcomeRejected,
		live.decided(t, taker, next, artifacts.DecisionRejected))
	live.requireNothingChanged(t, unchanged, next, pairing.NoticeOutcomeAcceptedByAll,
		live.acceptedByAll(t, next)...)
	live.requireNothingChanged(t, unchanged, next, pairing.NoticeOutcomeExpiredIncomplete,
		live.acceptedBy(t, next, vlt.a)...)

	require.Equal(t, vault.VersionStatusFinal, live.status(t, next.Hash()))
	require.Nil(t, live.invitationOf(t, next.Hash()).ExpiryNotice)
}

// A verified rejection of a version the node knows only by the hash of its
// own acceptance lets that acceptance go, with no version row needed: the
// version's own manifest and a participant's rejection suffice.
func TestARejectionClearsAHashOnlyAcceptanceWithoutAVersionRow(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	other := hashOf("another version the node accepted")

	live.seed(t, vlt.vaultID, func(ctx context.Context) error {
		versions := postgres.NewVaultVersionRepo(live.owner)

		for _, hash := range []string{next.Hash(), other} {
			err := versions.InsertHashOnly(ctx, vlt.vaultID,
				vault.HashOnly{VaultHash: hash, Sequence: null.Null[uint64]{}},
				[]byte("the node's acceptance of "+hash), live.now)
			if err != nil {
				return err
			}
		}

		return nil
	})

	require.Equal(t, vault.HandledAs(vault.HandlingHashOnlyCleared), live.notify(t, next,
		pairing.NoticeOutcomeRejected, live.decided(t, taker, next, artifacts.DecisionRejected)))

	memory := live.memory(t, vlt.vaultID)
	require.Equal(t, []vault.HashOnly{{VaultHash: other, Sequence: null.Null[uint64]{}}}, memory.HashOnly)
	require.Empty(t, live.status(t, next.Hash()), "a rejection stored the version")
	require.Empty(t, live.events(t))
}

// The depth of a version the node knows only by the hash of its acceptance
// is taken from any notice about it, and the acceptance goes once that depth
// is final already.
func TestANoticeRecordsTheDepthOfAVersionKnownOnlyByHash(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	later := successor(t, next, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	sibling := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})

	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)

	live.seed(t, vlt.vaultID, func(ctx context.Context) error {
		versions := postgres.NewVaultVersionRepo(live.owner)

		for _, hash := range []string{later.Hash(), sibling.Hash()} {
			err := versions.InsertHashOnly(ctx, vlt.vaultID,
				vault.HashOnly{VaultHash: hash, Sequence: null.Null[uint64]{}},
				[]byte("the node's acceptance of "+hash), live.now)
			if err != nil {
				return err
			}
		}

		return nil
	})

	live.notify(t, later, pairing.NoticeOutcomeUnknown)
	live.notify(t, sibling, pairing.NoticeOutcomeClientStopped)

	require.Equal(t, []vault.HashOnly{{VaultHash: later.Hash(), Sequence: null.From(uint64(2))}},
		live.memory(t, vlt.vaultID).HashOnly)
}

// ── expired before every participant accepted ────────────────────────────

// An expiry notice that carries every participant's verified acceptance is
// the same proof as an acceptance by all: the version is final. Sent for a
// sibling the node withdrew when another version of its depth became final,
// it is a conflict, recorded and reported once however often it comes.
func TestExpiredIncompleteWithACompleteSetIsProofOfAcceptance(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	sibling := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	live.invited(t, next)
	live.invited(t, sibling)

	handled := live.notify(t, next, pairing.NoticeOutcomeExpiredIncomplete, live.acceptedByAll(t, next)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, changesOf(handled))
	require.Equal(t, vault.VersionStatusFinal, live.status(t, next.Hash()))
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, sibling.Hash()))

	conflict := live.notify(t, sibling, pairing.NoticeOutcomeExpiredIncomplete, live.acceptedByAll(t, sibling)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeConflictRecorded}, changesOf(conflict))
	require.False(t, conflict.Quiet())

	again := live.notify(t, sibling, pairing.NoticeOutcomeExpiredIncomplete, live.acceptedByAll(t, sibling)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeConflictKnown}, changesOf(again))

	require.Equal(t, 1, live.rows(t, "vault_conflicts", "vault_id = $1", vlt.vaultID.UUID()))
	require.Len(t, live.reporter.calls(), 1)
}

// An expiry notice short of a participant's acceptance is kept with the
// invitation -- the verified acceptances only, and the first notice only --
// and changes nothing else.
func TestExpiredIncompleteIsRecordedOnceAsTheRevocationPrecondition(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	live.invited(t, next)

	forged := live.fabricatedBy(t, taker.id, next, artifacts.DecisionAccepted)
	handled := live.notify(t, next, pairing.NoticeOutcomeExpiredIncomplete,
		append(live.acceptedBy(t, next, vlt.b, vlt.a), forged)...)
	require.Equal(t, vault.HandledAs(vault.HandlingExpiryRecorded), handled)

	recorded := live.invitationOf(t, next.Hash()).ExpiryNotice
	require.NotNil(t, recorded)
	require.Equal(t, next.Hash(), recorded.Entry.Manifest.Hash())
	require.Equal(t, signerIDs(vlt.a, vlt.b), decisionSigners(recorded.Entry))
	require.Equal(t, live.now, recorded.ReceivedAt)

	live.now = live.now.Add(time.Minute)
	live.notify(t, next, pairing.NoticeOutcomeExpiredIncomplete, live.acceptedBy(t, next, vlt.a)...)

	again := live.invitationOf(t, next.Hash()).ExpiryNotice
	require.Equal(t, signerIDs(vlt.a, vlt.b), decisionSigners(again.Entry), "a later notice replaced the first")
	require.Equal(t, recorded.ReceivedAt, again.ReceivedAt)

	require.Equal(t, vault.VersionStatusPending, live.status(t, next.Hash()))
	require.Empty(t, live.events(t))
}

// A participant who accepted and was then lost leaves an expiry notice
// without its acceptance: the node keeps that notice beside the managers'
// acceptance, which still binds the node until they revoke it.
func TestAParticipantLostAfterAcceptingCanBeRevokedAround(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	live.managersAccept(t, live.invited(t, next))

	live.notify(t, next, pairing.NoticeOutcomeExpiredIncomplete, live.acceptedBy(t, next, vlt.a, vlt.b)...)

	invitation := live.invitationOf(t, next.Hash())
	require.Equal(t, vault.InvitationStateAccepted, invitation.State)
	require.Nil(t, invitation.Revocation)
	require.NotNil(t, invitation.ExpiryNotice, "the precondition of a revocation was not kept")
	require.NotContains(t, decisionSigners(invitation.ExpiryNotice.Entry), taker.signerID())
	require.Len(t, live.memory(t, vlt.vaultID).LiveAcceptances(), 1)
}

func decisionSigners(entry artifacts.LineageEntry) []ids.SignerID {
	signers := make([]ids.SignerID, 0, len(entry.Acceptances))
	for _, decision := range entry.Acceptances {
		signers = append(signers, ids.SignerID(decision.Acceptance.SignerID))
	}

	return signers
}

// ── proposed to a holder being removed ───────────────────────────────────

func notOffered() vault.Handled { return vault.DroppedFor(vault.DropReasonNotOffered) }

// replacedFor is the outcome of a frame about a vault this node gave up its
// seat in.
func replacedFor() vault.Handled {
	replaced := vault.HandledAs(vault.HandlingRefused)
	replaced.Reason = vault.ReasonMembershipReplaced

	return replaced
}

// A proposed version that keeps this node's seat is not an offer to it.
func TestAProposedNoticeThatDoesNotRemoveThisNodeIsDropped(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)

	live.requireNothingChanged(t, notOffered(), next, pairing.NoticeOutcomeProposed)
}

// A proposed version that removes this node but is not the next version
// after its current one, or does not follow it validly, is not kept. Each
// subtest builds its own vault.
func TestAProposedNoticeOfTheWrongDepthOrAnInvalidSuccessorIsDropped(t *testing.T) {
	t.Parallel()

	// proposedIn is a member vault and its next version, in which c gives
	// its seat to a new holder.
	type proposedIn struct {
		live *chainLive
		vlt  memberVault
		next artifacts.VaultManifest
	}

	// removing is a version after the vault's first in which a gives its
	// seat to a new holder.
	removing := func(t *testing.T, in proposedIn) artifacts.VaultManifest {
		t.Helper()

		return successor(t, in.vlt.first, in.live.now, map[uuid.UUID]chainHolder{in.vlt.a.id: in.live.holder(t)})
	}

	for name, proposed := range map[string]func(*testing.T, proposedIn) artifacts.VaultManifest{
		"one deeper": func(t *testing.T, in proposedIn) artifacts.VaultManifest {
			t.Helper()

			return successor(t, in.next, in.live.now, map[uuid.UUID]chainHolder{in.vlt.a.id: in.live.holder(t)})
		},
		"after another version": func(t *testing.T, in proposedIn) artifacts.VaultManifest {
			t.Helper()

			elsewhere := removing(t, in)
			elsewhere.PreviousVaultHash = hashOf("a version the node does not hold")
			require.NoError(t, elsewhere.Validate())

			return elsewhere
		},
		"not a valid successor of it": func(t *testing.T, in proposedIn) artifacts.VaultManifest {
			t.Helper()

			tooLong := removing(t, in)
			tooLong.ExpiresAtUnixMs = in.live.now.Add(31 * 24 * time.Hour).UnixMilli()
			require.NoError(t, tooLong.Validate())

			return tooLong
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			vlt := live.memberVault(t)
			next, _ := live.nextOf(t, vlt)

			live.requireNothingChanged(t, notOffered(), proposed(t, proposedIn{live: live, vlt: vlt, next: next}),
				pairing.NoticeOutcomeProposed)
		})
	}
}

// A proposed version that removes this node is kept as an offer for its
// managers to confirm -- information, not a decision: no invitation, no
// audit event, nothing that binds the node, and a sibling is still shown.
func TestAProposedNoticeThatRemovesThisNodeIsStoredAsAnOffer(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	removing := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})

	require.Equal(t, vault.HandledAs(vault.HandlingRemovalOfferStored),
		live.notify(t, removing, pairing.NoticeOutcomeProposed))

	require.Equal(t, vault.VersionStatusRemovalOffer, live.status(t, removing.Hash()))
	require.Zero(t, live.rows(t, "vault_invitations", "vault_hash = $1", removing.Hash()))
	require.Empty(t, live.events(t))
	require.Empty(t, live.memory(t, vlt.vaultID).LiveAcceptances())

	live.requireNothingChanged(t, vault.DroppedFor(vault.DropReasonVersionStored), removing,
		pairing.NoticeOutcomeProposed)

	next, _ := live.nextOf(t, vlt)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, next).Handling)
}

// A removal offer is a version with no decision of either kind like any
// other: offers and pending siblings of one previous version share its
// bound.
func TestRemovalOffersShareTheBoundOfTheirPredecessor(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)

	for index := range 4 {
		sibling := successor(t, vlt.first, live.now.Add(-time.Duration(index+30)*time.Second),
			map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
		require.Equal(t, vault.HandlingStoredPending, live.invite(t, sibling).Handling)
	}

	for index := range 20 {
		offer := successor(t, vlt.first, live.now.Add(-time.Duration(index)*time.Second),
			map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
		live.now = live.now.Add(time.Millisecond)
		require.Equal(t, vault.HandlingRemovalOfferStored,
			live.notify(t, offer, pairing.NoticeOutcomeProposed).Handling)
	}

	require.Equal(t, vault.MaxUndecidedPerPredecessor,
		live.rows(t, "vault_versions", "previous_vault_hash = $1", vlt.first.Hash()))
	require.Equal(t, vault.MaxUndecidedPerPredecessor,
		live.rows(t, "vault_versions", "status = 'removal_offer'"), "the newest offers were not the ones kept")
}

// ── conflicts and removed holders ────────────────────────────────────────

// Two versions of one depth, each accepted by all its participants: the
// first is final, the second -- withdrawn for the node when the first became
// final -- is a conflict, recorded and reported. The holder only the
// conflicting version removed signs no more; holders both versions kept
// still sign.
func TestTwoFinalVersionsOfOneDepthRecordAConflictAndSigningWorks(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	sibling := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.invited(t, next)
	live.invited(t, sibling)

	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)

	guarded := live.guardedVaultOn(t, vlt, next)
	looked, err := guarded.session(t, vlt.a, vlt.b)
	require.NoError(t, err, "b's session was refused before any version removed it")
	require.True(t, looked)

	handled := live.notify(t, sibling, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, sibling)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeConflictRecorded}, changesOf(handled))

	reports := live.reporter.calls()
	require.Len(t, reports, 1)
	require.Equal(t, next.Hash(), reports[0].Conflict.OwnVaultHash)
	require.Equal(t, sibling.Hash(), reports[0].Conflict.ConflictingVaultHash)

	require.Equal(t, map[uint64]string{1: next.Hash()}, live.finals(t, vlt.vaultID))
	require.Equal(t, vault.MembershipMember, live.vault(t, vlt.vaultID).Membership)
	require.Equal(t, signerIDs(vlt.b, vlt.c), removedIDs(live.memory(t, vlt.vaultID)))

	guarded.requireRefused(t, vlt.a, vlt.b)

	looked, err = guarded.session(t, vlt.a, taker)
	require.NoError(t, err, "the holders both versions kept no longer sign")
	require.True(t, looked)
}

// A version accepted by all its participants at a depth the node's chain
// holds a final version at forks off the chain, even when the node never
// stored it: the holders it removed are removed, the chain does not move, and
// the two versions of one depth are a conflict, recorded and reported.
func TestAVersionOffAnEarlierChainVersionRecordsAConflict(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	fork := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})

	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)

	handled := live.notify(t, fork, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, fork)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeConflictRecorded}, changesOf(handled))
	require.False(t, handled.Quiet())

	require.Equal(t, map[uint64]string{1: next.Hash()}, live.finals(t, vlt.vaultID))
	require.Empty(t, live.status(t, fork.Hash()), "a forking version was stored")
	require.Equal(t, signerIDs(vlt.b, vlt.c), removedIDs(live.memory(t, vlt.vaultID)))
	require.Equal(t, 1, live.rows(t, "vault_conflicts", ""))

	reports := live.reporter.calls()
	require.Len(t, reports, 1)
	require.Equal(t, next.Hash(), reports[0].Conflict.OwnVaultHash)
	require.Equal(t, fork.Hash(), reports[0].Conflict.ConflictingVaultHash)
	require.Empty(t, live.requester.calls(), "a fork of the first layout asked for a lineage")
}

// One piece of verified evidence -- a sibling of the node's final version,
// accepted by every participant -- ends in the same rows whatever the order
// it was delivered in: invited before its depth became final, invited after,
// or never invited at all. Each records one conflict and one report, the same
// removed holders and the same final chain.
func TestAConflictIsRecordedWhateverTheDeliveryOrder(t *testing.T) {
	t.Parallel()

	orders := map[string]func(t *testing.T, live *chainLive, next, sibling artifacts.VaultManifest){
		"invited before the depth was final": func(t *testing.T, live *chainLive, next, sibling artifacts.VaultManifest) {
			t.Helper()
			live.invited(t, sibling)
			live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
		},
		"invited after the depth was final": func(t *testing.T, live *chainLive, next, sibling artifacts.VaultManifest) {
			t.Helper()
			live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
			live.invite(t, sibling)
		},
		"never invited": func(t *testing.T, live *chainLive, next, _ artifacts.VaultManifest) {
			t.Helper()
			live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
		},
	}

	want := deliveryOutcome{
		changes:   []vault.ChainChange{vault.ChainChangeConflictRecorded},
		conflicts: []string{"own final against its sibling"},
		reports:   1, finals: 1, removed: 2, member: vault.MembershipMember,
	}

	// One subtest per order: each holds one of the package's throwaway
	// databases only while it runs.
	for name, deliver := range orders {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, want, deliveredInOrder(t, deliver))
		})
	}
}

// deliveryOutcome is what one delivery order of a sibling's evidence left.
type deliveryOutcome struct {
	changes   []vault.ChainChange
	conflicts []string
	reports   int
	finals    int
	removed   int
	member    vault.Membership
}

// deliveredInOrder delivers, after deliver, a sibling of the node's final
// version accepted by every participant, and reads what it left.
func deliveredInOrder(
	t *testing.T, deliver func(t *testing.T, live *chainLive, next, sibling artifacts.VaultManifest),
) deliveryOutcome {
	t.Helper()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	sibling := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})

	deliver(t, live, next, sibling)

	handled := live.notify(t, sibling, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, sibling)...)
	memory := live.memory(t, vlt.vaultID)

	conflicts := make([]string, 0, len(memory.Conflicts))

	for _, recorded := range memory.Conflicts {
		require.Equal(t, next.Hash(), recorded.OwnVaultHash)
		require.Equal(t, sibling.Hash(), recorded.ConflictingVaultHash)

		conflicts = append(conflicts, "own final against its sibling")
	}

	return deliveryOutcome{
		changes: changesOf(handled), conflicts: conflicts, reports: len(live.reporter.calls()),
		finals: len(live.finals(t, vlt.vaultID)), removed: len(removedIDs(memory)),
		member: live.vault(t, vlt.vaultID).Membership,
	}
}

// gaveUpSeat is a member vault in which this node gave up its seat through a
// version that removed it and that a participant had rejected before: the
// node's chain is still at the first version, which seats it.
func (l *chainLive) gaveUpSeat(t *testing.T) memberVault {
	t.Helper()

	vlt := l.memberVault(t)
	removing := successor(t, vlt.first, l.now, map[uuid.UUID]chainHolder{vlt.a.id: l.holder(t)})
	l.invited(t, removing)

	rejecter := l.holders[removing.Participants[0].SignerID]
	l.notify(t, removing, pairing.NoticeOutcomeRejected, l.decided(t, rejecter, removing, artifacts.DecisionRejected))

	handled := l.notify(t, removing, pairing.NoticeOutcomeAcceptedByAll, l.acceptedByAll(t, removing)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeRemovedOnly}, changesOf(handled))
	require.True(t, handled.Replaced)
	require.Equal(t, uint64(0), l.vault(t, vlt.vaultID).FinalSequence)

	return vlt
}

// A node that gave up its seat through a version it could not make final is
// offered nothing more: a version that would remove it again is not kept.
func TestAProposedNoticeToANodeThatGaveUpItsSeatIsDropped(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.gaveUpSeat(t)

	again := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	live.requireNothingChanged(t, replacedFor(), again, pairing.NoticeOutcomeProposed)
}

// A node that gave up its seat makes no version of the vault final: the
// version that replaced it is the last thing it records there, whether a
// later version keeps the others or would remove it once more.
func TestANodeThatGaveUpItsSeatMakesNoVersionFinal(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.gaveUpSeat(t)

	keeping, _ := live.nextOf(t, vlt)
	removing := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})

	for _, version := range []artifacts.VaultManifest{keeping, removing} {
		live.requireNothingChanged(t, replacedFor(), version, pairing.NoticeOutcomeAcceptedByAll,
			live.acceptedByAll(t, version)...)
	}

	require.Empty(t, live.finals(t, vlt.vaultID))
}

// A holder being removed is offered the version that removes it, and when
// every participant of that version accepted it the node makes it final and
// gives up its seat: it takes part in no session of the vault again.
func TestARemovedHolderLearnsItIsReplaced(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.guardedVault(t)
	removing := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})

	live.notify(t, removing, pairing.NoticeOutcomeProposed)
	require.Equal(t, vault.VersionStatusRemovalOffer, live.status(t, removing.Hash()))

	handled := live.notify(t, removing, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, removing)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, changesOf(handled))
	require.True(t, handled.Replaced)
	require.False(t, handled.Quiet())

	row := live.vault(t, vlt.vaultID)
	require.Equal(t, vault.MembershipReplaced, row.Membership)
	require.Equal(t, uint64(1), row.FinalSequence)
	require.Equal(t, []string{
		event(audit.EventTypeVaultReplaced, removing.Hash(), vlt.vaultID),
		event(audit.EventTypeVaultVersionFinal, removing.Hash(), vlt.vaultID),
	}, live.events(t))

	for _, quorum := range [][]chainHolder{{vlt.a, vlt.b}, {vlt.a, vlt.c}} {
		vlt.requireRefused(t, quorum...)
	}
}

// A removed holder that was offline while the version removing it and the
// version after that both became final hears of both on connect, in either
// order, and gets the lineage it asked for. The later version's notice alone
// asks for the lineage and stores nothing; the version removing the node,
// from its notice or from the lineage, makes it replaced and is the last
// thing it records: nothing of the later version is kept, and nothing more
// is asked for.
func TestARemovedHolderOfflineAcrossTwoFinalsLearnsOnConnect(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)

	type offline struct {
		vlt             memberVault
		removing, after artifacts.VaultManifest
		lineage         []artifacts.LineageEntry
	}

	prepare := func() offline {
		vlt := live.memberVault(t)
		removing := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
		after := successor(t, removing, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})

		return offline{
			vlt: vlt, removing: removing, after: after,
			lineage: []artifacts.LineageEntry{rootEntry(vlt.first), live.entry(t, removing), live.entry(t, after)},
		}
	}

	// The later version first: it asks for the lineage, which replaces the
	// node at the version removing it and stops there.
	laterFirst := prepare()
	live.requireNothingChanged(t, vault.HandledAs(vault.HandlingLineageRequested), laterFirst.after,
		pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, laterFirst.after)...)
	require.Equal(t, []ids.VaultID{laterFirst.vlt.vaultID}, live.requester.calls())

	applied := live.sendLineage(t, laterFirst.vlt.vaultID, laterFirst.lineage...)
	require.Equal(t, vault.HandlingLineageApplied, applied.Handling)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, applied.Changes)
	require.True(t, applied.Replaced)

	live.requireNothingChanged(t, replacedFor(), laterFirst.removing, pairing.NoticeOutcomeAcceptedByAll,
		live.acceptedByAll(t, laterFirst.removing)...)

	// The version removing the node first, then the later one, then the
	// lineage: each after the first is refused.
	removingFirst := prepare()
	handled := live.notify(t, removingFirst.removing, pairing.NoticeOutcomeAcceptedByAll,
		live.acceptedByAll(t, removingFirst.removing)...)
	require.True(t, handled.Replaced)

	for _, run := range []offline{laterFirst, removingFirst} {
		for _, outcome := range []pairing.NoticeOutcome{
			pairing.NoticeOutcomeAcceptedByAll, pairing.NoticeOutcomeExpiredIncomplete,
		} {
			live.requireNothingChanged(t, replacedFor(), run.after, outcome, live.acceptedByAll(t, run.after)...)
		}

		live.requireNothingChanged(t, replacedFor(), run.after, pairing.NoticeOutcomeProposed)

		beyond := successor(t, run.after, live.now, map[uuid.UUID]chainHolder{run.vlt.b.id: live.holder(t)})
		live.requireNothingChanged(t, replacedFor(), beyond, pairing.NoticeOutcomeAcceptedByAll,
			live.acceptedByAll(t, beyond)...)

		before := live.snapshot(t)
		require.Equal(t, replacedFor(), live.sendLineage(t, run.vlt.vaultID, run.lineage...))
		require.Equal(t, before, live.snapshot(t), "a lineage after the replacing version wrote something")
	}

	require.Len(t, live.requester.calls(), 1, "a vault the node was replaced in was asked about")

	for _, run := range []offline{laterFirst, removingFirst} {
		row := live.vault(t, run.vlt.vaultID)
		require.Equal(t, vault.MembershipReplaced, row.Membership)
		require.Equal(t, uint64(1), row.FinalSequence)
		require.Equal(t, map[uint64]string{1: run.removing.Hash()}, live.finals(t, run.vlt.vaultID))
		require.Empty(t, live.status(t, run.after.Hash()), "a version of a vault the node left was stored")

		memory := live.memory(t, run.vlt.vaultID)
		require.Equal(t, []ids.SignerID{run.vlt.a.signerID()}, removedIDs(memory))
		require.NotContains(t, chainKnown(memory), run.after.Hash())
		require.Equal(t, []string{
			event(audit.EventTypeVaultReplaced, run.removing.Hash(), run.vlt.vaultID),
			event(audit.EventTypeVaultVersionFinal, run.removing.Hash(), run.vlt.vaultID),
		}, live.eventsOf(t, run.vlt.vaultID))
	}
}

// A lineage that replaces this node part way along makes final the versions
// up to the one removing it and stops there: nothing of a later version is
// kept, and the outcome names only what it did.
func TestALineageThatReplacesThisNodeStopsAtThatVersion(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	removing := successor(t, next, live.now, map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	after := successor(t, removing, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})

	applied := live.sendLineage(t, vlt.vaultID,
		rootEntry(vlt.first), live.entry(t, next), live.entry(t, removing), live.entry(t, after))
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal, vault.ChainChangeMadeFinal}, applied.Changes)
	require.True(t, applied.Replaced)

	require.Equal(t, map[uint64]string{1: next.Hash(), 2: removing.Hash()}, live.finals(t, vlt.vaultID))
	require.Equal(t, uint64(2), live.vault(t, vlt.vaultID).FinalSequence)
	require.Empty(t, live.status(t, after.Hash()))
	require.NotContains(t, chainKnown(live.memory(t, vlt.vaultID)), after.Hash())
	require.Equal(t, signerIDs(vlt.a, vlt.c), removedIDs(live.memory(t, vlt.vaultID)))
}

// A lineage that forks off the node's chain through a version withdrawn for
// the node that removed it records that conflict and gives up the seat, and
// records nothing of the forking versions after it.
func TestAForkThroughAWithdrawnVersionRemovingThisNodeStopsThere(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, _ := live.nextOf(t, vlt)
	removing := successor(t, vlt.first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})
	after := successor(t, removing, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.invited(t, removing)

	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, removing.Hash()))

	applied := live.sendLineage(t, vlt.vaultID, rootEntry(vlt.first), live.entry(t, removing), live.entry(t, after))
	require.Equal(t, vault.HandlingLineageApplied, applied.Handling)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeConflictRecorded}, applied.Changes)
	require.True(t, applied.Replaced)

	memory := live.memory(t, vlt.vaultID)
	require.Len(t, memory.Conflicts, 1)
	require.Equal(t, signerIDs(vlt.a, vlt.c), removedIDs(memory), "a holder a later forking version removed")
	require.Len(t, live.reporter.calls(), 1)
	require.Equal(t, vault.MembershipReplaced, live.vault(t, vlt.vaultID).Membership)
}

// Once this node gave up its seat, nothing a hub sends about the vault is
// recorded -- a notice of any outcome about any version, a withdrawn version
// one deeper whose acceptance by all would be a conflict, a lineage, a later
// version's invitation, the node's own decisions after a restore -- and no
// lineage is asked for. Each subtest builds its own vault the node gave up
// its seat in, with all three versions.
func TestAVaultThisNodeWasReplacedInTakesNothingMore(t *testing.T) {
	t.Parallel()

	const (
		keepingTheOthers  = "a version keeping the others"
		aWithdrawnVersion = "a withdrawn version"
		removingItAgain   = "a version removing it again"
	)

	replaced := func(t *testing.T) (*chainLive, memberVault, map[string]artifacts.VaultManifest) {
		t.Helper()

		live := newChainLive(t)
		vlt := live.gaveUpSeat(t)
		live.markRestored(t, vlt.vaultID)

		keeping, _ := live.nextOf(t, vlt)
		withdrawn := successor(t, vlt.first, live.now.Add(-time.Second),
			map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
		live.stored(t, withdrawn, vault.VersionStatusWithdrawn)
		again := successor(t, vlt.first, live.now.Add(-2*time.Second),
			map[uuid.UUID]chainHolder{vlt.a.id: live.holder(t)})

		return live, vlt, map[string]artifacts.VaultManifest{
			keepingTheOthers: keeping, aWithdrawnVersion: withdrawn, removingItAgain: again,
		}
	}

	for _, name := range []string{keepingTheOthers, aWithdrawnVersion, removingItAgain} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live, vlt, versions := replaced(t)
			version, named := versions[name]
			require.True(t, named)

			requests := len(live.requester.calls())
			rejecter := live.holders[version.Participants[len(version.Participants)-1].SignerID]

			for _, notice := range []struct {
				outcome   pairing.NoticeOutcome
				decisions []pairing.SignedVaultDecision
			}{
				{pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, version)},
				{pairing.NoticeOutcomeExpiredIncomplete, live.acceptedByAll(t, version)},
				{pairing.NoticeOutcomeExpiredIncomplete, live.acceptedBy(t, version, rejecter)},
				{pairing.NoticeOutcomeRejected, []pairing.SignedVaultDecision{
					live.decided(t, rejecter, version, artifacts.DecisionRejected),
				}},
				{pairing.NoticeOutcomeProposed, nil},
				{pairing.NoticeOutcomeClientStopped, nil},
				{pairing.NoticeOutcomeUnknown, nil},
			} {
				live.requireNothingChanged(t, replacedFor(), version, notice.outcome, notice.decisions...)
			}

			before := live.snapshot(t)
			require.Equal(t, replacedFor(), live.invite(t, version))
			require.Equal(t, replacedFor(),
				live.sendLineage(t, vlt.vaultID, rootEntry(vlt.first), live.entry(t, version)))
			require.Equal(t, vault.HandledAs(vault.HandlingIgnored), live.sendOwn(t, vlt.vaultID,
				live.own(t, version.Hash(), artifacts.DecisionAccepted)))
			require.Equal(t, before, live.snapshot(t), "a frame about a vault the node left wrote something")
			require.Len(t, live.requester.calls(), requests, "a vault the node was replaced in was asked about")
		})
	}
}

// A notice about a version deeper than the node's chain reaches stores
// nothing, whatever its outcome; once the version between is final, the
// same notice makes it final.
func TestADeeperOutcomeIsNotStoredOutOfOrder(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next, taker := live.nextOf(t, vlt)
	deeperTaker := live.holder(t)
	deeper := successor(t, next, live.now, map[uuid.UUID]chainHolder{taker.id: deeperTaker})

	live.requireNothingChanged(t, vault.HandledAs(vault.HandlingLineageRequested), deeper,
		pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, deeper)...)
	live.requireNothingChanged(t, unplaced(), deeper, pairing.NoticeOutcomeRejected,
		live.decided(t, deeperTaker, deeper, artifacts.DecisionRejected))
	live.requireNothingChanged(t, unplaced(), deeper, pairing.NoticeOutcomeExpiredIncomplete,
		live.acceptedBy(t, deeper, vlt.a)...)
	live.requireNothingChanged(t, notOffered(), deeper, pairing.NoticeOutcomeProposed)

	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
	handled := live.notify(t, deeper, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, deeper)...)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, changesOf(handled))

	require.Equal(t, map[uint64]string{1: next.Hash(), 2: deeper.Hash()}, live.finals(t, vlt.vaultID))
	require.Equal(t, uint64(2), live.vault(t, vlt.vaultID).FinalSequence)
}

// A notice about a version the node holds nothing of -- in a vault it has no
// row for, or on a previous version it never saw -- leaves no row and no
// audit event, whatever its outcome and however genuine its decisions. Each
// subtest builds its own member vault and both versions; only every
// participant's acceptance of the version on an unknown previous one asks for
// the member vault's lineage.
func TestNoticesOnUnknownVersionsLeaveNoRow(t *testing.T) {
	t.Parallel()

	const (
		withoutARow     = "a vault without a row"
		unknownPrevious = "an unknown previous version"
	)

	unknown := func(t *testing.T) (
		*chainLive, memberVault, artifacts.VaultManifest, map[string]artifacts.VaultManifest,
	) {
		t.Helper()

		live := newChainLive(t)
		vlt := live.memberVault(t)

		stranger := live.firstVersion(t, live.self, live.holder(t), live.holder(t))
		unknownVault := successor(t, stranger, live.now,
			map[uuid.UUID]chainHolder{stranger.Participants[0].SignerID: live.holder(t)})

		onUnknown, _ := live.nextOf(t, vlt)
		onUnknown.PreviousVaultHash = hashOf("a version the node never saw " + uuid.NewString())
		require.NoError(t, onUnknown.Validate())

		return live, vlt, stranger, map[string]artifacts.VaultManifest{
			withoutARow: unknownVault, unknownPrevious: onUnknown,
		}
	}

	for _, name := range []string{withoutARow, unknownPrevious} {
		for outcome, decisionsOf := range map[pairing.NoticeOutcome]func(
			t *testing.T, live *chainLive, manifest artifacts.VaultManifest, rejecter chainHolder,
		) []pairing.SignedVaultDecision{
			pairing.NoticeOutcomeAcceptedByAll: func(
				t *testing.T, live *chainLive, manifest artifacts.VaultManifest, _ chainHolder,
			) []pairing.SignedVaultDecision {
				t.Helper()

				return live.acceptedByAll(t, manifest)
			},
			pairing.NoticeOutcomeRejected: func(
				t *testing.T, live *chainLive, manifest artifacts.VaultManifest, rejecter chainHolder,
			) []pairing.SignedVaultDecision {
				t.Helper()

				return []pairing.SignedVaultDecision{live.decided(t, rejecter, manifest, artifacts.DecisionRejected)}
			},
			pairing.NoticeOutcomeExpiredIncomplete: func(
				t *testing.T, live *chainLive, manifest artifacts.VaultManifest, rejecter chainHolder,
			) []pairing.SignedVaultDecision {
				t.Helper()

				return live.acceptedBy(t, manifest, rejecter)
			},
			pairing.NoticeOutcomeClientStopped: nil,
			pairing.NoticeOutcomeProposed:      nil,
			pairing.NoticeOutcomeUnknown:       nil,
		} {
			t.Run(name+" "+string(outcome), func(t *testing.T) {
				t.Parallel()

				live, vlt, stranger, manifests := unknown(t)
				manifest, named := manifests[name]
				require.True(t, named)

				var decisions []pairing.SignedVaultDecision

				if decisionsOf != nil {
					rejecter := live.holders[manifest.Participants[len(manifest.Participants)-1].SignerID]
					decisions = decisionsOf(t, live, manifest, rejecter)
				}

				before := live.snapshot(t)

				live.notify(t, manifest, outcome, decisions...)

				require.Equal(t, before, live.snapshot(t), "the notice wrote something")
				require.Zero(t, live.rows(t, "vaults", "vault_id = $1", stranger.VaultID))
				require.Zero(t, live.rows(t, "vault_versions", ""))
				require.Zero(t, live.rows(t, "vault_pending_lineages", ""))
				require.Empty(t, live.events(t))

				var asked []ids.VaultID
				if name == unknownPrevious && outcome == pairing.NoticeOutcomeAcceptedByAll {
					asked = []ids.VaultID{vlt.vaultID}
				}

				require.Equal(t, asked, live.requester.calls(), "the notice asked for a lineage, or did not ask")
			})
		}
	}
}

// ── a node joining a vault ───────────────────────────────────────────────

// A joining node joins only through a proposal it stored and its managers
// accepted, on the lineage it stored for it: every participant's acceptance
// of a proposal the managers have not accepted, or of one that expired
// before they could, leaves the vault as it was.
func TestAJoiningNodeJoinsOnlyThroughTheProposalItsManagersAccepted(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)
	live.sendLineage(t, path.vaultID, path.lineage...)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)

	expired := path.next(t, live.self, live.now.Add(-2*time.Hour))
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, expired).Handling)

	live.requireNothingChanged(t, unplaced(), path.proposal, pairing.NoticeOutcomeAcceptedByAll,
		live.acceptedByAll(t, path.proposal)...)
	live.requireNothingChanged(t, unplaced(), expired, pairing.NoticeOutcomeAcceptedByAll,
		live.acceptedByAll(t, expired)...)
	live.requireNothingChanged(t, notOffered(), path.proposal, pairing.NoticeOutcomeProposed)
	require.Equal(t, vault.StateJoining, live.vault(t, path.vaultID).State)
	require.Empty(t, live.events(t))

	live.managersAccept(t, live.invitationOf(t, path.proposal.Hash()))

	handled := live.notify(t, path.proposal, pairing.NoticeOutcomeAcceptedByAll,
		live.acceptedByAll(t, path.proposal)...)
	require.Contains(t, changesOf(handled), vault.ChainChangeMadeFinal)

	row := live.vault(t, path.vaultID)
	require.Equal(t, vault.StateJoined, row.State)
	require.Equal(t, uint64(2), row.FinalSequence)
	require.Equal(t, map[uint64]string{1: path.v1.Hash(), 2: path.proposal.Hash()}, live.finals(t, path.vaultID))
}
