package vaultservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The managers' confirmation that this node leaves a vault with one
// version, through the API process's own service over a real database,
// against the removal offers the signer process stored.

func (d *apiDecisions) confirmRemoval(
	ctx context.Context, vaultID ids.VaultID, vaultHash string,
) (view.VaultView, error) {
	return d.confirmRemovalAs(ctx, d.principal, vaultID, vaultHash)
}

func (d *apiDecisions) confirmRemovalAs(
	ctx context.Context, principal auth.Principal, vaultID ids.VaultID, vaultHash string,
) (view.VaultView, error) {
	resp, err := d.service.ConfirmRemoval(ctx, principal, vaultservice.ConfirmRemovalDTO{
		VaultID: vaultID.UUID(), VaultHash: vaultHash,
	})

	return resp.Item, err
}

func confirmBy(t *testing.T, decisions *apiDecisions, vaultID ids.VaultID, vaultHash string) func() error {
	t.Helper()

	return func() error {
		_, err := decisions.confirmRemoval(context.WithoutCancel(t.Context()), vaultID, vaultHash)

		return err
	}
}

// offered is a version of the member vault in which this node gives its
// seat to a new holder, offered as the hub offers it.
func (l *chainLive) offered(t *testing.T, member memberVault, created time.Time) artifacts.VaultManifest {
	t.Helper()

	removing := successor(t, member.first, created, map[uuid.UUID]chainHolder{member.a.id: l.holder(t)})
	require.Equal(t, vault.HandledAs(vault.HandlingRemovalOfferStored),
		l.notify(t, removing, pairing.NoticeOutcomeProposed))

	return removing
}

// requireRemovalRefusal checks that err refuses a removal record for the
// reason named.
func requireRemovalRefusal(t *testing.T, err error, refusal vault.RemovalRefusal) {
	t.Helper()

	require.ErrorIs(t, err, errorz.VaultRemovalNotAllowed)

	resolved := errorz.Resolve(err)
	require.NotNil(t, resolved)
	require.Equal(t, refusal.String(), resolved.Params[errorz.ParamReason])
}

// requireRemovalRefused checks that a removal record was refused for the
// reason named and that nothing was written.
func (l *chainLive) requireRemovalRefused(t *testing.T, refusal vault.RemovalRefusal, confirm func() error) {
	t.Helper()

	before := l.snapshot(t)

	requireRemovalRefusal(t, confirm(), refusal)
	require.Equal(t, before, l.snapshot(t), "a refused removal record wrote something")
}

// The removal record takes exactly the hash of a version the hub offers as
// removing this node, on the node's current version, still able to become
// final: an unknown hash, the hash of a version that keeps this node --
// pending or withdrawn -- or of the current version itself are one refusal,
// so the operation tells nothing about which versions the node stores. A
// withdrawn offer and one on a version the chain has not reached are refused
// for what they are. The record is written with its audit event, nothing is
// signed, and the answer is the vault as committed. A repeat answers the
// record stored; a second offer on the same previous version is refused.
func TestRemovalRecordTakesOnlyTheHashOfAnOffer(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	offer := live.offered(t, member, live.now)
	other := live.offered(t, member, live.now.Add(time.Second))
	rejected := live.offered(t, member, live.now.Add(2*time.Second))
	live.notify(t, rejected, pairing.NoticeOutcomeRejected,
		live.decided(t, member.b, rejected, artifacts.DecisionRejected))
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, rejected.Hash()))

	keeping := successor(t, member.first, live.now.Add(3*time.Second),
		map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
	live.invited(t, keeping)

	keepingWithdrawn := successor(t, member.first, live.now.Add(5*time.Second),
		map[uuid.UUID]chainHolder{member.b.id: live.holder(t)})
	live.stored(t, keepingWithdrawn, vault.VersionStatusWithdrawn)

	deeper := successor(t, keeping, live.now.Add(4*time.Second),
		map[uuid.UUID]chainHolder{member.a.id: live.holder(t)})
	live.stored(t, deeper, vault.VersionStatusRemovalOffer)

	// A version removing this node that was never offered as such: the node
	// considers no version that takes its seat, so only storage could hold
	// one, and it is no offer either.
	unoffered := successor(t, member.first, live.now.Add(6*time.Second),
		map[uuid.UUID]chainHolder{member.a.id: live.holder(t)})
	live.stored(t, unoffered, vault.VersionStatusPending)

	for _, hash := range []string{
		hashOf("no version of this vault"), keeping.Hash(), keepingWithdrawn.Hash(), unoffered.Hash(),
		member.first.Hash(),
	} {
		live.requireRemovalRefused(t, vault.RemovalRefusalUnknownHash, confirmBy(t, decisions, member.vaultID, hash))
	}

	live.requireRemovalRefused(t, vault.RemovalRefusalWithdrawn,
		confirmBy(t, decisions, member.vaultID, rejected.Hash()))
	live.requireRemovalRefused(t, vault.RemovalRefusalNotCurrent,
		confirmBy(t, decisions, member.vaultID, deeper.Hash()))

	decisions.clock.set(live.now.Add(time.Minute))

	answer, err := decisions.confirmRemoval(t.Context(), member.vaultID, offer.Hash())
	require.NoError(t, err)
	require.Equal(t, null.From(view.RemovalRecordView{VaultHash: offer.Hash(), RecordedAt: decisions.clock.Now()}),
		answer.RemovalRecord)

	found, err := decisions.service.Find(t.Context(), decisions.principal, member.vaultID)
	require.NoError(t, err)
	require.Equal(t, found.Item, answer, "the answer is not the vault as committed")

	require.Equal(t, []vault.RemovalRecord{{
		PreviousVaultHash: member.first.Hash(), RemovingVaultHash: offer.Hash(), RecordedAt: decisions.clock.Now(),
	}}, live.memory(t, member.vaultID).Removals)
	require.Equal(t, []string{event(audit.EventTypeVaultRemovalRecorded, offer.Hash(), member.vaultID)},
		live.eventsOf(t, member.vaultID))
	require.Zero(t, decisions.identity.calls(), "a removal record was signed")

	before := live.snapshot(t)

	again, err := decisions.confirmRemoval(t.Context(), member.vaultID, offer.Hash())
	require.NoError(t, err)
	require.Equal(t, answer, again)
	require.Equal(t, before, live.snapshot(t), "a repeated removal record wrote something")

	live.requireRemovalRefused(t, vault.RemovalRefusalSiblingLive,
		confirmBy(t, decisions, member.vaultID, other.Hash()))
}

// A removal record binds the node like an acceptance: while it stands the
// managers accept no other version on the same previous version, a rival
// the hub proposes is deferred, and the node's own rejection never rejects
// the offered version. A participant's verified rejection of the offered
// version clears it, and the managers may accept another version again.
func TestARemovalRecordBlocksASiblingUntilARejectionClearsIt(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	offer := live.offered(t, member, live.now)
	sibling := live.invited(t, successor(t, member.first, live.now.Add(time.Second),
		map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))
	marks := decisions.marks(t, sibling.InvitationID)

	_, err := decisions.confirmRemoval(t.Context(), member.vaultID, offer.Hash())
	require.NoError(t, err)

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationSiblingLive, func() error {
		_, err := decisions.accept(t.Context(), sibling.InvitationID, marks)

		return err
	})

	rival := successor(t, member.first, live.now.Add(2*time.Second),
		map[uuid.UUID]chainHolder{member.b.id: live.holder(t)})
	deferred, err := live.service.Invited(t.Context(), rival)
	require.NoError(t, err)
	require.Equal(t, vault.HandlingDeferred, deferred.Handling)

	_, err = live.rejections.Reject(t.Context(), offer.Hash(), vault.RejectionCauseStopped)
	require.NoError(t, err)
	require.Zero(t, live.signer.calls(), "the node rejected the version its managers confirmed")

	live.notify(t, offer, pairing.NoticeOutcomeRejected, live.decided(t, member.b, offer, artifacts.DecisionRejected))
	require.Empty(t, live.memory(t, member.vaultID).Removals, "a rejected version's removal record was kept")
	require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, offer.Hash()))

	_, err = decisions.accept(t.Context(), sibling.InvitationID, marks)
	require.NoError(t, err)
}

// The confirmed version becoming final leaves the node out of the vault by
// the chain's own step, which settles the record; nothing more is recorded
// for the vault afterwards.
func TestAConfirmedRemovalBecomingFinalLeavesTheNodeReplaced(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	offer := live.offered(t, member, live.now)
	other := live.offered(t, member, live.now.Add(time.Second))

	_, err := decisions.confirmRemoval(t.Context(), member.vaultID, offer.Hash())
	require.NoError(t, err)

	live.notify(t, offer, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, offer)...)

	row := live.vault(t, member.vaultID)
	require.Equal(t, vault.MembershipReplaced, row.Membership)
	require.Equal(t, uint64(1), row.FinalSequence)
	require.Empty(t, live.memory(t, member.vaultID).Removals)
	require.Equal(t, []string{
		event(audit.EventTypeVaultRemovalRecorded, offer.Hash(), member.vaultID),
		event(audit.EventTypeVaultReplaced, offer.Hash(), member.vaultID),
		event(audit.EventTypeVaultVersionFinal, offer.Hash(), member.vaultID),
	}, live.eventsOf(t, member.vaultID))

	for _, hash := range []string{offer.Hash(), other.Hash()} {
		live.requireRemovalRefused(t, vault.RemovalRefusalNotCurrent, confirmBy(t, decisions, member.vaultID, hash))
	}
}

// A vault marked restored from a backup considers no proposal and takes no
// removal record; once the mark is cleared, the record is taken.
func TestAMarkedVaultConsidersNoProposalAndTakesNoRemovalRecord(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	offer := live.offered(t, member, live.now)
	live.markRestored(t, member.vaultID)

	before := live.snapshot(t)
	proposal := successor(t, member.first, live.now.Add(time.Second),
		map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})

	handled, err := live.service.Invited(t.Context(), proposal)
	require.NoError(t, err)
	require.Equal(t, vault.HandlingRefused, handled.Handling)
	require.Equal(t, vault.ReasonRestoredFromBackup, handled.Reason)
	require.Equal(t, before, live.snapshot(t), "a marked vault stored a proposal")

	live.requireRefusedUnsigned(t, decisions, errorz.VaultRestoredFromBackup,
		confirmBy(t, decisions, member.vaultID, offer.Hash()))

	live.clearRestored(t, member.vaultID)
	require.NoError(t, confirmBy(t, decisions, member.vaultID, offer.Hash())())
}

// Only an owner records a removal, and only of a vault this node holds: an
// operator is refused, and a vault the node has no row of, or is only
// joining, is not found.
func TestARemovalRecordIsTakenOnlyFromAnOwnerOfAHeldVault(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)
	_, operator := businessPrincipal(t, live.owner, live.ownerUnit, "Second")

	member := live.memberVault(t)
	offer := live.offered(t, member, live.now)
	joining := live.joiningVault(t, live.firstVersion(t, live.holder(t), live.holder(t)))

	before := live.snapshot(t)

	_, err := decisions.confirmRemovalAs(t.Context(), operator, member.vaultID, offer.Hash())
	require.ErrorIs(t, err, auth.ErrForbidden)
	require.Equal(t, before, live.snapshot(t), "an operator's removal record wrote something")

	for _, vaultID := range []ids.VaultID{ids.VaultID(uuid.Must(uuid.NewV7())), joining} {
		live.requireRefusedUnsigned(t, decisions, errorz.VaultNotFound,
			confirmBy(t, decisions, vaultID, offer.Hash()))
	}
}

// An acceptance of this node known only by a version's hash binds it on
// every previous version, so it blocks a removal record as a sibling would.
func TestAnAcceptanceKnownOnlyByHashBlocksARemovalRecord(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	offer := live.offered(t, member, live.now)
	live.acceptedByHash(t, live.invited(t, successor(t, member.first, live.now.Add(time.Second),
		map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})))

	live.requireRemovalRefused(t, vault.RemovalRefusalSiblingLive,
		confirmBy(t, decisions, member.vaultID, offer.Hash()))
}
