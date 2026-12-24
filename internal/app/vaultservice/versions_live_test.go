package vaultservice_test

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// What a hub sends about a vault's later versions -- a proposed version, a
// lineage, the node's own earlier decisions -- runs against a real database
// under the signer process's own role, so every bound and every guard the
// schema keeps is the one production runs under.

// ── sending frames ───────────────────────────────────────────────────────

func (l *chainLive) invite(t *testing.T, manifest artifacts.VaultManifest) vault.Handled {
	t.Helper()

	handled, err := l.service.Invited(t.Context(), manifest)
	require.NoError(t, err)

	return handled
}

func (l *chainLive) sendLineage(t *testing.T, vaultID ids.VaultID, entries ...artifacts.LineageEntry) vault.Handled {
	t.Helper()

	handled, err := l.service.Lineage(t.Context(), vaultID, entries)
	require.NoError(t, err)

	return handled
}

func (l *chainLive) sendOwn(t *testing.T, vaultID ids.VaultID, decisions ...artifact.Signed) vault.Handled {
	t.Helper()

	handled, err := l.service.OwnDecisions(t.Context(), vaultID, decisions)
	require.NoError(t, err)

	return handled
}

// own is this node's own signed decision on a version, as the hub returns it.
func (l *chainLive) own(t *testing.T, vaultHash string, decision artifacts.Decision) artifact.Signed {
	t.Helper()

	return signedBy(t, l.self, l.self.id, vaultHash, decision, l.now)
}

func signedBy(
	t *testing.T, key chainHolder, signer uuid.UUID, vaultHash string, decision artifacts.Decision, at time.Time,
) artifact.Signed {
	t.Helper()

	acceptance, err := artifacts.NewVaultAcceptance(key.private, vaultHash, signer, decision, at.UnixMilli())
	require.NoError(t, err)

	return artifact.Signed{Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature}
}

// ── building vaults ──────────────────────────────────────────────────────

// firstVersionOf is a first version of the vault with this id.
func (l *chainLive) firstVersionOf(t *testing.T, vaultID uuid.UUID, holders ...chainHolder) artifacts.VaultManifest {
	t.Helper()

	manifest := l.firstVersion(t, holders...)
	manifest.VaultID = vaultID
	require.NoError(t, manifest.Validate())

	return manifest
}

// firstVersionWithSeats is a created first version of the vault with this
// id that names a seat of its own for each holder, any two of them signing.
func (l *chainLive) firstVersionWithSeats(
	t *testing.T, vaultID uuid.UUID, holders ...chainHolder,
) artifacts.VaultManifest {
	t.Helper()

	manifest := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion2, VaultID: vaultID, Change: artifacts.ChangeCreated,
		AccessRule:      accessrule.Rule{Threshold: 2},
		CreatedAtUnixMs: l.now.Add(-time.Hour).UnixMilli(), ExpiresAtUnixMs: l.now.Add(time.Hour).UnixMilli(),
	}

	for _, holder := range byID(holders) {
		manifest.Participants = append(manifest.Participants, holder.participant(artifacts.NewSeat(uuid.New())))
		manifest.AccessRule.Optional = append(manifest.AccessRule.Optional, holder.id)
	}

	require.NoError(t, manifest.Validate())

	return manifest
}

// resigned is entry with the acceptance of one participant signed once more,
// at another instant: as valid as the first, in other bytes.
func resigned(
	t *testing.T, entry artifacts.LineageEntry, holder chainHolder, at time.Time,
) artifacts.LineageEntry {
	t.Helper()

	acceptance, err := artifacts.NewVaultAcceptance(holder.private, entry.Manifest.Hash(), holder.id,
		artifacts.DecisionAccepted, at.UnixMilli())
	require.NoError(t, err)

	again := withAcceptance(entry, artifacts.SignedVaultDecision{
		Acceptance: acceptance, IdentityPublicKey: holder.public,
	})
	require.NoError(t, again.VerifyAcceptances())
	require.NotEqual(t, entry.Canonical(), again.Canonical(), "the premise fails")

	return again
}

// forged is entry with the acceptance of one participant signed by a key
// the version does not record for it.
func (l *chainLive) forged(t *testing.T, entry artifacts.LineageEntry, holder chainHolder) artifacts.LineageEntry {
	t.Helper()

	impostor := newChainHolder(t)

	acceptance, err := artifacts.NewVaultAcceptance(impostor.private, entry.Manifest.Hash(), holder.id,
		artifacts.DecisionAccepted, l.now.UnixMilli())
	require.NoError(t, err)

	forged := withAcceptance(entry, artifacts.SignedVaultDecision{
		Acceptance: acceptance, IdentityPublicKey: impostor.public,
	})
	require.Error(t, forged.VerifyAcceptances(), "the premise fails")

	return forged
}

// withAcceptance is entry with the acceptance of the decision's signer
// replaced by decision.
func withAcceptance(entry artifacts.LineageEntry, decision artifacts.SignedVaultDecision) artifacts.LineageEntry {
	acceptances := slices.Clone(entry.Acceptances)
	for index := range acceptances {
		if acceptances[index].Acceptance.SignerID == decision.Acceptance.SignerID {
			acceptances[index] = decision
		}
	}

	return artifacts.LineageEntry{Manifest: entry.Manifest, Acceptances: acceptances}
}

// seatedJoinPath is a joinPath whose first version names seats, carried in
// its lineage with every participant's acceptance.
func (l *chainLive) seatedJoinPath(t *testing.T, vaultID uuid.UUID) joinPath {
	t.Helper()

	path := joinPath{x: l.holder(t), y: l.holder(t), z: l.holder(t), w: l.holder(t)}
	path.root = l.firstVersionWithSeats(t, vaultID, path.x, path.y, path.z)
	path.v1 = successor(t, path.root, l.now, map[uuid.UUID]chainHolder{path.z.id: path.w})
	path.proposal = successor(t, path.v1, l.now, map[uuid.UUID]chainHolder{path.w.id: l.self})
	path.lineage = []artifacts.LineageEntry{l.entry(t, path.root), l.entry(t, path.v1)}
	path.vaultID = ids.VaultID(vaultID)

	return path
}

// joinPath is a vault this node is not in yet: a first version held by x, y
// and z, then v1 in which w took z's seat, and a proposal on v1 that seats
// this node in w's seat. lineage is the vault's lineage up to v1.
type joinPath struct {
	vaultID    ids.VaultID
	root, v1   artifacts.VaultManifest
	proposal   artifacts.VaultManifest
	lineage    []artifacts.LineageEntry
	x, y, z, w chainHolder
}

func (l *chainLive) joinPath(t *testing.T, vaultID uuid.UUID, created time.Time) joinPath {
	t.Helper()

	path := joinPath{x: l.holder(t), y: l.holder(t), z: l.holder(t), w: l.holder(t)}
	path.root = l.firstVersionOf(t, vaultID, path.x, path.y, path.z)
	path.v1 = successor(t, path.root, l.now, map[uuid.UUID]chainHolder{path.z.id: path.w})
	path.proposal = successor(t, path.v1, created, map[uuid.UUID]chainHolder{path.w.id: l.self})
	path.lineage = []artifacts.LineageEntry{rootEntry(path.root), l.entry(t, path.v1)}
	path.vaultID = ids.VaultID(vaultID)

	return path
}

// next is another proposal on the path's v1 that seats this node, created at
// another instant.
func (p joinPath) next(t *testing.T, self chainHolder, created time.Time) artifacts.VaultManifest {
	t.Helper()

	return successor(t, p.v1, created, map[uuid.UUID]chainHolder{p.w.id: self})
}

// ── reading back ─────────────────────────────────────────────────────────

// rows counts the rows of a table that match a condition.
func (l *chainLive) rows(t *testing.T, table, where string, args ...any) int {
	t.Helper()

	query := `SELECT count(*) FROM ` + table
	if where != "" {
		query += ` WHERE ` + where
	}

	var count int

	require.NoError(t, l.owner.Client(t.Context()).QueryRow(t.Context(), query, args...).Scan(&count))

	return count
}

func (l *chainLive) invitationOf(t *testing.T, vaultHash string) vault.Invitation {
	t.Helper()

	invitation, found, err := postgres.NewVaultVersionRepo(l.owner).InvitationByHash(t.Context(), vaultHash)
	require.NoError(t, err)
	require.True(t, found, "no invitation is stored for the version")

	return invitation
}

func (l *chainLive) markRestored(t *testing.T, vaultID ids.VaultID) {
	t.Helper()

	l.seed(t, vaultID, func(ctx context.Context) error {
		affected, err := postgres.NewVaultRepo(l.owner).SetRestoredFromBackup(ctx, vaultID, true, l.now)
		require.Equal(t, int64(1), affected)

		return err
	})
}

func (l *chainLive) managersRevoke(t *testing.T, invitation vault.Invitation) []byte {
	t.Helper()

	revocation := []byte("the managers' revocation of " + invitation.VaultHash)
	invitation.Revocation = &vault.StoredAcceptance{
		Source: vault.DecisionSourceManager, ArtifactBytes: revocation, ArtifactHash: artifact.Hash(revocation),
		DecidedAt: l.now,
	}
	invitation.UpdatedAt = l.now

	l.seed(t, invitation.VaultID, func(ctx context.Context) error {
		affected, err := postgres.NewVaultVersionRepo(l.owner).SetRevocation(ctx, invitation)
		require.Equal(t, int64(1), affected)

		return err
	})

	return revocation
}

func hashes(entries []artifacts.LineageEntry) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry.Manifest.Hash())
	}

	return out
}

func storedVersionOf(memory vault.Memory, vaultHash string) (vault.Version, bool) {
	for _, version := range memory.Versions {
		if version.VaultHash == vaultHash {
			return version, true
		}
	}

	return vault.Version{}, false
}

// ── a member's later versions ────────────────────────────────────────────

// A considered version is stored pending with an undecided invitation for
// the managers, and its receipt leaves no audit event: only decisions do.
func TestAConsideredVersionIsStoredWithAPendingInvitationAndNoAuditEvent(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	proposal := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})

	handled := live.invite(t, proposal)
	require.Equal(t, vault.HandlingStoredPending, handled.Handling)
	require.Nil(t, handled.Answer, "an undecided version was answered")

	require.Equal(t, vault.VersionStatusPending, live.status(t, proposal.Hash()))

	invitation := live.invitationOf(t, proposal.Hash())
	require.Equal(t, vault.InvitationStatePending, invitation.State)
	require.Equal(t, vault.InvitationKindReplacement, invitation.Kind)
	require.Equal(t, vlt.vaultID, invitation.VaultID)
	require.Nil(t, invitation.Manager)
	require.Nil(t, invitation.NodeRejection)
	require.False(t, invitation.ExpiredAt.Valid)
	require.True(t, invitation.ExpiresAt.Equal(time.UnixMilli(proposal.ExpiresAtUnixMs)))

	require.Empty(t, live.events(t), "the receipt of a later version left an audit event")
	require.Zero(t, live.rows(t, "vault_known_participants", ""), "a stored proposal made its participants known")
	require.Empty(t, live.requester.calls())
}

// A version the rules refuse leaves no trace at all: not a row in any table,
// not an audit event, not a request to the hub.
func TestARefusedVersionLeavesNoTrace(t *testing.T) {
	t.Parallel()

	type setup func(t *testing.T, live *chainLive) artifacts.VaultManifest

	cases := []struct {
		name   string
		reason vault.Reason
		build  setup
	}{
		{
			name:   "a holder the node knows was removed",
			reason: vault.ReasonHolderNotFresh,
			build: func(t *testing.T, live *chainLive) artifacts.VaultManifest {
				t.Helper()

				vlt := live.memberVault(t)
				gone := live.holder(t)

				live.seed(t, vlt.vaultID, func(ctx context.Context) error {
					return postgres.NewVaultVersionRepo(live.owner).AddRemoved(ctx, vlt.vaultID,
						[]vault.RemovedParticipant{{
							SignerID: gone.signerID(), IdentityFingerprint: gone.public.Fingerprint(),
							EncryptionFingerprint: gone.encryption.Fingerprint(), RemovedByVaultHash: hashOf("earlier"),
						}}, live.now)
				})

				return successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: gone})
			},
		},
		{
			name:   "a fork below the node's current version",
			reason: vault.ReasonForkBelow,
			build: func(t *testing.T, live *chainLive) artifacts.VaultManifest {
				t.Helper()

				vlt := live.memberVault(t)
				final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
				require.NoError(t, live.makeFinal(t, live.entry(t, final)))

				return successor(t, vlt.first, live.now.Add(time.Millisecond),
					map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
			},
		},
		{
			name:   "a sequence deeper than the node stores",
			reason: vault.ReasonManifestInvalid,
			build: func(t *testing.T, live *chainLive) artifacts.VaultManifest {
				t.Helper()

				vlt := live.memberVault(t)
				deep := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
				deep.Sequence = vault.MaxSequence + 1

				return deep
			},
		},
		{
			name:   "a newcomer proposal that does not seat this node",
			reason: vault.ReasonNewcomerMisnamed,
			build: func(t *testing.T, live *chainLive) artifacts.VaultManifest {
				t.Helper()

				path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)
				require.Equal(t, vault.HandlingLineageHeld,
					live.sendLineage(t, path.vaultID, path.lineage...).Handling)

				return successor(t, path.v1, live.now, map[uuid.UUID]chainHolder{path.w.id: live.holder(t)})
			},
		},
	}

	for _, refused := range cases {
		t.Run(refused.name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			proposal := refused.build(t, live)
			before := live.snapshot(t)

			handled := live.invite(t, proposal)
			require.Equal(t, vault.HandlingRefused, handled.Handling)
			require.Equal(t, refused.reason, handled.Reason)
			require.Nil(t, handled.Answer)

			require.Equal(t, before, live.snapshot(t), "a refused version left a trace")
			require.Empty(t, live.requester.calls(), "a refused version asked the hub for a lineage")
		})
	}
}

// A re-delivered invitation is answered with the latest decision stored for
// it, byte for byte, and judged no further: nothing is undecided, the
// managers' decision, their revocation after it, the node's own rejection.
func TestARedeliveredInvitationAnswersTheLatestStoredDecision(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	accepted := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	rejected := successor(t, vlt.first, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})

	require.Equal(t, vault.HandlingStoredPending, live.invite(t, accepted).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, rejected).Handling)

	answered := func(manifest artifacts.VaultManifest) *vault.StoredAcceptance {
		t.Helper()

		before := live.snapshot(t)
		handled := live.invite(t, manifest)
		require.Equal(t, vault.HandlingAnsweredStored, handled.Handling)
		require.Equal(t, before, live.snapshot(t), "answering a stored invitation changed something")

		return handled.Answer
	}

	require.Nil(t, answered(accepted), "an undecided invitation was answered with a decision")

	live.managersAccept(t, live.invitationOf(t, accepted.Hash()))
	require.Equal(t, live.invitationOf(t, accepted.Hash()).Manager.ArtifactBytes, answered(accepted).ArtifactBytes)

	revocation := live.managersRevoke(t, live.invitationOf(t, accepted.Hash()))
	require.Equal(t, revocation, answered(accepted).ArtifactBytes, "the revocation is the latest decision")

	live.nodeRejects(t, live.invitationOf(t, rejected.Hash()))
	require.Equal(t, live.invitationOf(t, rejected.Hash()).NodeRejection.ArtifactBytes,
		answered(rejected).ArtifactBytes)

	require.Empty(t, live.requester.calls())
}

// While the managers' acceptance of one version is live, a sibling on the
// same previous version waits and is not stored; once that version is
// withdrawn, the sibling's next delivery is considered.
func TestADeferredSiblingIsConsideredAfterTheFirstIsWithdrawn(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	first := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	sibling := successor(t, vlt.first, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})

	require.Equal(t, vault.HandlingStoredPending, live.invite(t, first).Handling)
	live.managersAccept(t, live.invitationOf(t, first.Hash()))

	before := live.snapshot(t)
	handled := live.invite(t, sibling)
	require.Equal(t, vault.HandlingDeferred, handled.Handling)
	require.Equal(t, vault.ReasonSiblingLive, handled.Reason)
	require.Equal(t, before, live.snapshot(t), "a deferred sibling was stored")

	require.NoError(t, live.withdraw(t, first, vault.WithdrawalCauseRejected))

	require.Equal(t, vault.HandlingStoredPending, live.invite(t, sibling).Handling)
	require.Equal(t, vault.VersionStatusPending, live.status(t, sibling.Hash()))
}

// A version deeper than the next one, on a previous version the node does
// not hold, asks the hub for the lineage and stores nothing; once the
// lineage brought the node's chain to that previous version, the next
// delivery of the version is considered.
func TestADeeperVersionRequestsALineage(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	deeper := successor(t, next, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})

	before := live.snapshot(t)
	handled := live.invite(t, deeper)
	require.Equal(t, vault.HandlingLineageRequested, handled.Handling)
	require.Equal(t, before, live.snapshot(t), "asking for a lineage stored something")
	require.Equal(t, []ids.VaultID{vlt.vaultID}, live.requester.calls())

	applied := live.sendLineage(t, vlt.vaultID, rootEntry(vlt.first), live.entry(t, next))
	require.Equal(t, vault.HandlingLineageApplied, applied.Handling)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, applied.Changes)
	require.Equal(t, vault.VersionStatusFinal, live.status(t, next.Hash()))

	require.Equal(t, vault.HandlingStoredPending, live.invite(t, deeper).Handling)
	require.Equal(t, vault.VersionStatusPending, live.status(t, deeper.Hash()))
}

// ── a newcomer's proposals and lineages ──────────────────────────────────

// A lineage that arrives first is held; the invitation it leads to then
// binds it: the vault gets a joining row holding the lineage's first
// version, the lineage's later entries are stored for the proposal, the
// proposal is pending, and the lineage is no longer held. Nothing is made
// known and nothing is audited.
func TestALineageBeforeItsInvitationBindsWhenTheInvitationArrives(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, 1, live.rows(t, "vault_pending_lineages", "vault_id = $1", path.vaultID.UUID()))
	require.Zero(t, live.rows(t, "vaults", "vault_id = $1", path.vaultID.UUID()), "a held lineage made a vault row")

	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)

	memory := live.memory(t, path.vaultID)
	require.Equal(t, vault.StateJoining, memory.Vault.State)
	require.Equal(t, path.root.Hash(), memory.Vault.VaultHash)

	lineage, ok := memory.NewcomerLineage(path.proposal.Hash())
	require.True(t, ok, "the stored proposal has no lineage")
	require.Equal(t, hashes(path.lineage), hashes(lineage))

	entry, ok := storedVersionOf(memory, path.v1.Hash())
	require.True(t, ok)
	require.Equal(t, vault.VersionStatusProvisional, entry.Status)
	require.Equal(t, path.proposal.Hash(), entry.BoundTo)

	require.Equal(t, vault.VersionStatusPending, live.status(t, path.proposal.Hash()))
	require.Zero(t, live.rows(t, "vault_pending_lineages", ""), "the lineage the proposal took is still held")
	require.Zero(t, live.rows(t, "vault_known_participants", ""))
	require.Empty(t, live.events(t))
}

// An invitation that arrives before its lineage asks for the lineage and
// stores nothing -- no vault row either; the lineage is then held, and the
// invitation's next delivery is judged again from the start and binds it.
func TestAnInvitationBeforeItsLineageRequestsAndThenBinds(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)

	before := live.snapshot(t)
	handled := live.invite(t, path.proposal)
	require.Equal(t, vault.HandlingLineageRequested, handled.Handling)
	require.Equal(t, before, live.snapshot(t), "asking for a lineage stored something")
	require.Equal(t, []ids.VaultID{path.vaultID}, live.requester.calls())

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)

	memory := live.memory(t, path.vaultID)
	lineage, ok := memory.NewcomerLineage(path.proposal.Hash())
	require.True(t, ok)
	require.Equal(t, hashes(path.lineage), hashes(lineage))
}

// A hub can make the node consider a proposal on a lineage it fabricated --
// a first version and holders it controls -- but cannot keep the genuine one
// out: while the managers decided nothing, the genuine lineage is held, its
// proposal replaces the fabricated first version, and the fabricated
// proposal and its lineage entries are gone.
func TestAFabricatedLineageDoesNotBlockTheGenuineOne(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vaultID := uuid.Must(uuid.NewV7())
	fabricated := live.joinPath(t, vaultID, live.now)
	genuine := live.joinPath(t, vaultID, live.now)
	require.NotEqual(t, fabricated.root.Hash(), genuine.root.Hash())

	require.Equal(t, vault.HandlingLineageHeld,
		live.sendLineage(t, fabricated.vaultID, fabricated.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, fabricated.proposal).Handling)

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, genuine.vaultID, genuine.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, genuine.proposal).Handling)

	memory := live.memory(t, genuine.vaultID)
	require.Equal(t, genuine.root.Hash(), memory.Vault.VaultHash, "the fabricated first version stayed")
	require.Equal(t, vault.StateJoining, memory.Vault.State)

	for _, gone := range []string{fabricated.proposal.Hash(), fabricated.v1.Hash()} {
		_, kept := storedVersionOf(memory, gone)
		require.False(t, kept, "a version of the fabricated lineage is still stored")
	}

	require.Equal(t, vault.VersionStatusPending, live.status(t, genuine.proposal.Hash()))

	lineage, ok := memory.NewcomerLineage(genuine.proposal.Hash())
	require.True(t, ok)
	require.Equal(t, hashes(genuine.lineage), hashes(lineage))
	require.Zero(t, live.rows(t, "vault_invitations", "vault_hash = $1", fabricated.proposal.Hash()))
	require.Empty(t, live.events(t))
}

// A joining node whose earlier proposal can no longer become final takes the
// next proposal on the same lineage: the lineage entry it stored is reused
// and now leads to the new proposal. A proposal on another first version is
// not considered once the managers decided on the vault.
func TestANewcomerWhoseAcceptanceWasWithdrawnTakesTheNextProposal(t *testing.T) {
	t.Parallel()

	type ending func(t *testing.T, live *chainLive, path joinPath)

	endings := []struct {
		name string
		end  ending
	}{
		{
			name: "accepted by the managers, then withdrawn by a verified rejection",
			end: func(t *testing.T, live *chainLive, path joinPath) {
				t.Helper()

				live.managersAccept(t, live.invitationOf(t, path.proposal.Hash()))
				require.NoError(t, live.withdraw(t, path.proposal, vault.WithdrawalCauseRejected))
			},
		},
		{
			name: "rejected by the node itself",
			end: func(t *testing.T, live *chainLive, path joinPath) {
				t.Helper()

				live.nodeRejects(t, live.invitationOf(t, path.proposal.Hash()))
			},
		},
	}

	for _, earlier := range endings {
		t.Run(earlier.name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)

			require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
			require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
			earlier.end(t, live, path)

			next := path.next(t, live.self, live.now.Add(time.Millisecond))
			require.Equal(t, vault.HandlingStoredPending, live.invite(t, next).Handling)

			memory := live.memory(t, path.vaultID)
			entry, ok := storedVersionOf(memory, path.v1.Hash())
			require.True(t, ok)
			require.Equal(t, vault.VersionStatusProvisional, entry.Status)
			require.Equal(t, next.Hash(), entry.BoundTo, "the lineage entry does not lead to the next proposal")

			lineage, ok := memory.NewcomerLineage(next.Hash())
			require.True(t, ok)
			require.Equal(t, hashes(path.lineage), hashes(lineage))
			require.Equal(t, vault.VersionStatusPending, live.status(t, next.Hash()))
			require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, path.proposal.Hash()),
				"the decided earlier proposal was deleted")
		})
	}

	t.Run("a proposal on another first version after a manager decision", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vaultID := uuid.Must(uuid.NewV7())
		path := live.joinPath(t, vaultID, live.now)
		other := live.joinPath(t, vaultID, live.now)

		require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
		require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
		endings[0].end(t, live, path)

		before := live.snapshot(t)

		dropped := live.sendLineage(t, other.vaultID, other.lineage...)
		require.Equal(t, vault.DroppedFor(vault.DropReasonRootMismatch), dropped)
		require.Equal(t, before, live.snapshot(t), "a lineage from another first version was kept")

		// Held as a hub could have had it held before the managers decided.
		live.seed(t, other.vaultID, func(ctx context.Context) error {
			return postgres.NewVaultVersionRepo(live.owner).HoldLineage(ctx, other.vaultID, other.lineage, live.now)
		})

		held := live.snapshot(t)
		refused := live.invite(t, other.proposal)
		require.Equal(t, vault.HandlingRefused, refused.Handling)
		require.Equal(t, vault.ReasonRootMismatch, refused.Reason)
		require.Equal(t, held, live.snapshot(t), "a proposal on another first version left a trace")
		require.Equal(t, vault.VersionStatusWithdrawn, live.status(t, path.proposal.Hash()))
	})
}

// A joining node's late proposal for a vault it holds no row of -- never
// seen, or evicted since -- stores nothing and signs nothing: there is no
// vault to show it in, and a hub cannot make the node keep anything for a
// vault it does not take part in.
func TestANewcomerWithoutAVaultRowStoresNothingOnALateVersion(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now.Add(-2*time.Hour))
	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)

	live.requireNothingWritten(t, func() {
		handled := live.invite(t, path.proposal)
		require.Equal(t, vault.DroppedFor(vault.DropReasonNoVault), handled)
		require.Nil(t, handled.Answer)
		require.Zero(t, live.sweep(t, 10))
	})
}

// ── the node's own decisions after a restore ─────────────────────────────

// The node takes back its own decisions only in a vault marked as restored
// from a backup; for any other vault, or one it holds no row of, the frame
// is not read at all.
func TestOwnDecisionsAreIgnoredForAnUnmarkedVault(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	unknown := hashOf("a version the node knows only by its hash")

	before := live.snapshot(t)
	require.Equal(t, vault.HandledAs(vault.HandlingIgnored),
		live.sendOwn(t, vlt.vaultID, live.own(t, unknown, artifacts.DecisionAccepted)))
	require.Equal(t, vault.HandledAs(vault.HandlingIgnored),
		live.sendOwn(t, ids.VaultID(uuid.Must(uuid.NewV7())), live.own(t, unknown, artifacts.DecisionAccepted)))
	require.Equal(t, before, live.snapshot(t))
}

// In a vault marked as restored, the node's own acceptance of a version it
// does not otherwise hold is kept by hash; one of its first version, of a
// final version or of a version withdrawn for it is not; a decision signed
// by another key is ignored; and its own rejection of a hash clears it.
func TestOwnDecisionsOnAMarkedVaultStoreHashOnlyAcceptances(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	withdrawn := successor(t, final, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))
	live.stored(t, withdrawn, vault.VersionStatusWithdrawn)
	live.markRestored(t, vlt.vaultID)

	unknown := hashOf("a version the node knows only by its hash")
	foreign := hashOf("a version another signer accepted")
	events := live.events(t)

	handled := live.sendOwn(t, vlt.vaultID,
		live.own(t, unknown, artifacts.DecisionAccepted),
		live.own(t, vlt.first.Hash(), artifacts.DecisionAccepted),
		live.own(t, final.Hash(), artifacts.DecisionAccepted),
		live.own(t, withdrawn.Hash(), artifacts.DecisionAccepted),
		signedBy(t, vlt.b, live.self.id, foreign, artifacts.DecisionAccepted, live.now),
	)
	require.Equal(t, vault.HandlingDecisionsApplied, handled.Handling)

	memory := live.memory(t, vlt.vaultID)
	require.Equal(t, []vault.HashOnly{{VaultHash: unknown, Sequence: null.Null[uint64]{}}}, memory.HashOnly)
	require.Equal(t, events, live.events(t), "taking back own decisions left an audit event")

	require.Equal(t, vault.HandlingDecisionsApplied,
		live.sendOwn(t, vlt.vaultID, live.own(t, unknown, artifacts.DecisionRejected)).Handling)
	require.Empty(t, live.memory(t, vlt.vaultID).HashOnly, "the node's own rejection did not clear its acceptance")
}

// The node's own acceptance of a version at a depth its chain already
// reaches is not kept, whether the depth is known when the acceptance
// arrives or only once the version itself arrives later.
func TestAHashOnlyAcceptanceOfADepthAlreadyFinalIsNotKept(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))
	live.markRestored(t, vlt.vaultID)

	// A sibling of the final version, stored at its depth after it.
	known := successor(t, vlt.first, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	live.stored(t, known, vault.VersionStatusPending)

	require.Equal(t, vault.HandlingDecisionsApplied,
		live.sendOwn(t, vlt.vaultID, live.own(t, known.Hash(), artifacts.DecisionAccepted)).Handling)
	require.Empty(t, live.memory(t, vlt.vaultID).HashOnly, "an acceptance at a final depth was kept")

	// A sibling the node knows only by hash until it arrives.
	later := successor(t, vlt.first, live.now.Add(2*time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})

	require.Equal(t, vault.HandlingDecisionsApplied,
		live.sendOwn(t, vlt.vaultID, live.own(t, later.Hash(), artifacts.DecisionAccepted)).Handling)
	require.Len(t, live.memory(t, vlt.vaultID).HashOnly, 1)

	require.Equal(t, vault.HandlingHashOnlyUpdated, live.invite(t, later).Handling)
	require.Empty(t, live.memory(t, vlt.vaultID).HashOnly, "an acceptance whose depth is final once known was kept")
	require.Empty(t, live.invitationOrNone(t, later.Hash()), "the version known by hash was stored as a proposal")
}

func (l *chainLive) invitationOrNone(t *testing.T, vaultHash string) []vault.Invitation {
	t.Helper()

	invitation, found, err := postgres.NewVaultVersionRepo(l.owner).InvitationByHash(t.Context(), vaultHash)
	require.NoError(t, err)

	if !found {
		return nil
	}

	return []vault.Invitation{invitation}
}

// The depth of a version known only by hash is recorded when the version
// arrives, and the version is not offered as a proposal.
func TestAHashOnlyAcceptanceTakesTheDepthOfTheVersionWhenItArrives(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	live.markRestored(t, vlt.vaultID)
	later := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})

	require.Equal(t, vault.HandlingDecisionsApplied,
		live.sendOwn(t, vlt.vaultID, live.own(t, later.Hash(), artifacts.DecisionAccepted)).Handling)
	require.Equal(t, vault.HandlingHashOnlyUpdated, live.invite(t, later).Handling)
	require.Equal(t, []vault.HashOnly{{VaultHash: later.Hash(), Sequence: null.From(uint64(1))}},
		live.memory(t, vlt.vaultID).HashOnly)
	require.Empty(t, live.invitationOrNone(t, later.Hash()))
}

// ── what a hostile hub can send ──────────────────────────────────────────

// A lineage the node cannot rely on, in any of the shapes the frames carry
// without refusing them, is dropped before anything is stored: no row, no
// audit event, no answer, no request.
func TestAHostileLineageIsDroppedWithoutATrace(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)
	accepted := path.lineage[1]

	strangers := artifacts.LineageEntry{Manifest: path.v1, Acceptances: nil}
	for _, holder := range []chainHolder{path.x, path.y, path.z} {
		acceptance, err := artifacts.NewVaultAcceptance(holder.private, path.v1.Hash(), holder.id,
			artifacts.DecisionAccepted, live.now.UnixMilli())
		require.NoError(t, err)

		strangers.Acceptances = append(strangers.Acceptances,
			artifacts.SignedVaultDecision{Acceptance: acceptance, IdentityPublicKey: holder.public})
	}

	doubled := artifacts.LineageEntry{
		Manifest: path.v1, Acceptances: append(accepted.Acceptances[:1:1], accepted.Acceptances...),
	}

	rejecting := artifacts.LineageEntry{Manifest: path.v1, Acceptances: nil}
	for _, decision := range accepted.Acceptances {
		holder := live.holders[decision.Acceptance.SignerID]
		rejection, err := artifacts.NewVaultAcceptance(holder.private, path.v1.Hash(), holder.id,
			artifacts.DecisionRejected, live.now.UnixMilli())
		require.NoError(t, err)

		rejecting.Acceptances = append(rejecting.Acceptances,
			artifacts.SignedVaultDecision{Acceptance: rejection, IdentityPublicKey: decision.IdentityPublicKey})
	}

	member := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})

	cases := []struct {
		name    string
		vaultID ids.VaultID
		entries []artifacts.LineageEntry
		drop    vault.DropReason
	}{
		{"no versions at all", path.vaultID, nil, vault.DropReasonUnverified},
		{
			"a version twice", path.vaultID,
			[]artifacts.LineageEntry{path.lineage[0], accepted, accepted}, vault.DropReasonUnverified,
		},
		{
			"versions out of order", path.vaultID,
			[]artifacts.LineageEntry{accepted, path.lineage[0]}, vault.DropReasonUnverified,
		},
		{"a lineage of another vault", vlt.vaultID, path.lineage, vault.DropReasonOtherVault},
		{
			"acceptances by the previous version's holders", path.vaultID,
			[]artifacts.LineageEntry{path.lineage[0], strangers}, vault.DropReasonUnverified,
		},
		{
			"an acceptance twice", path.vaultID,
			[]artifacts.LineageEntry{path.lineage[0], doubled}, vault.DropReasonUnverified,
		},
		{
			"rejections in place of acceptances", path.vaultID,
			[]artifacts.LineageEntry{path.lineage[0], rejecting}, vault.DropReasonUnverified,
		},
		{
			"an unaccepted version after the chain", vlt.vaultID,
			[]artifacts.LineageEntry{rootEntry(vlt.first), {Manifest: member, Acceptances: nil}},
			vault.DropReasonUnverified,
		},
	}

	for _, hostile := range cases {
		before := live.snapshot(t)

		require.Equal(t, vault.DroppedFor(hostile.drop), live.sendLineage(t, hostile.vaultID, hostile.entries...),
			hostile.name)
		require.Equal(t, before, live.snapshot(t), "%s left a trace", hostile.name)
	}

	require.Empty(t, live.requester.calls())
	require.Empty(t, live.reporter.calls())
}

// A lineage for a vault the node holds in a state no lineage changes, or
// for a vault it is joining while an acceptance of its own is live there,
// is dropped without a trace.
func TestALineageForAVaultItCannotTakeIsDropped(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)

	invited := live.firstVersion(t, live.self, live.holder(t))
	stored, err := vault.NewVault(vault.Params{
		VaultID: ids.VaultID(invited.VaultID), Manifest: invited,
		ExpiresAt: time.UnixMilli(invited.ExpiresAtUnixMs).UTC(),
	}, live.now.Add(-time.Minute))
	require.NoError(t, err)

	inserted, err := postgres.NewVaultRepo(live.owner).Insert(t.Context(), stored)
	require.NoError(t, err)
	require.True(t, inserted)

	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)
	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
	live.managersAccept(t, live.invitationOf(t, path.proposal.Hash()))

	before := live.snapshot(t)
	require.Equal(t, vault.DroppedFor(vault.DropReasonNotJoinable),
		live.sendLineage(t, ids.VaultID(invited.VaultID), rootEntry(invited)))
	require.Equal(t, vault.DroppedFor(vault.DropReasonLiveAcceptance),
		live.sendLineage(t, path.vaultID, path.lineage...))
	require.Equal(t, before, live.snapshot(t))
}

// The node's own decisions a hub returns, in the shapes the frames carry
// without refusing them, store nothing unless the node verifies each as its
// own and it stands: a decision under another key or another signer id,
// altered or undecodable bytes, an acceptance and its rejection in either
// order, a repeated rejection, an acceptance of the first version, of a
// final version or of a version withdrawn for the node.
func TestHostileOwnDecisionsStoreNothing(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	final := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	withdrawn := successor(t, final, live.now, map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})
	require.NoError(t, live.makeFinal(t, live.entry(t, final)))
	live.stored(t, withdrawn, vault.VersionStatusWithdrawn)
	live.markRestored(t, vlt.vaultID)

	unknown := hashOf("a version the node knows only by its hash")
	accepted := live.own(t, unknown, artifacts.DecisionAccepted)
	rejected := live.own(t, unknown, artifacts.DecisionRejected)

	altered := accepted
	altered.Canonical = live.own(t, hashOf("another version"), artifacts.DecisionAccepted).Canonical

	other := live.holder(t)

	// Another vault of the node's, with a later version stored: a decision
	// names a version by hash alone, so the hub can return one of its
	// decisions as one of this vault.
	elsewhere := live.memberVault(t)
	elsewhereVersion := successor(t, elsewhere.first, live.now,
		map[uuid.UUID]chainHolder{elsewhere.c.id: live.holder(t)})
	live.stored(t, elsewhereVersion, vault.VersionStatusPending)

	cases := []struct {
		name      string
		decisions []artifact.Signed
	}{
		{"none", nil},
		{"under another signer's key", []artifact.Signed{
			signedBy(t, vlt.b, live.self.id, unknown, artifacts.DecisionAccepted, live.now),
		}},
		{"by another signer id under the node's key", []artifact.Signed{
			signedBy(t, live.self, other.id, unknown, artifacts.DecisionAccepted, live.now),
		}},
		{"with altered bytes", []artifact.Signed{altered}},
		{"undecodable", []artifact.Signed{{Canonical: []byte("not a decision"), IdentitySignature: make([]byte, 64)}}},
		{"an acceptance, then its rejection", []artifact.Signed{accepted, rejected}},
		{"a rejection, then its acceptance", []artifact.Signed{rejected, accepted}},
		{"a rejection twice", []artifact.Signed{rejected, rejected}},
		{"of the first version", []artifact.Signed{live.own(t, vlt.first.Hash(), artifacts.DecisionAccepted)}},
		{"of a final version", []artifact.Signed{live.own(t, final.Hash(), artifacts.DecisionAccepted)}},
		{"of a withdrawn version", []artifact.Signed{live.own(t, withdrawn.Hash(), artifacts.DecisionAccepted)}},
		{"of another vault's later version", []artifact.Signed{
			live.own(t, elsewhereVersion.Hash(), artifacts.DecisionAccepted),
		}},
		{"of another vault's first version", []artifact.Signed{
			live.own(t, elsewhere.first.Hash(), artifacts.DecisionAccepted),
		}},
		{"an own acceptance with a trailing byte", []artifact.Signed{nonCanonical(t, accepted)}},
	}

	for _, hostile := range cases {
		before := live.snapshot(t)

		require.Equal(t, vault.HandlingDecisionsApplied, live.sendOwn(t, vlt.vaultID, hostile.decisions...).Handling,
			hostile.name)
		require.Equal(t, before, live.snapshot(t), "own decisions %s left a trace", hostile.name)
	}

	// The same acceptance twice is kept once.
	live.sendOwn(t, vlt.vaultID, accepted, accepted)
	require.Len(t, live.memory(t, vlt.vaultID).HashOnly, 1)
}

// Whatever a hub sends, the node keeps no more than its bounds: considered
// and late versions per previous version and the rejections it signs for
// late ones, joining vaults with no decision, held lineages, and nothing at
// all for the decisions of a vault it does not take its decisions back in.
func TestHubInputCannotGrowVaultStorage(t *testing.T) {
	t.Parallel()

	const sent = 20

	t.Run("considered siblings on one previous version", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vlt := live.memberVault(t)

		for index := range sent {
			sibling := successor(t, vlt.first, live.now.Add(time.Duration(index)*time.Millisecond),
				map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
			require.Equal(t, vault.HandlingStoredPending, live.invite(t, sibling).Handling)
		}

		require.Equal(t, vault.MaxUndecidedPerPredecessor, live.rows(t, "vault_versions", "vault_id = $1",
			vlt.vaultID.UUID()))
		require.Equal(t, vault.MaxUndecidedPerPredecessor, live.rows(t, "vault_invitations", "vault_id = $1",
			vlt.vaultID.UUID()))
	})

	t.Run("late versions on one previous version", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vlt := live.memberVault(t)
		bound := vault.MaxUndecidedPerPredecessor + vault.MaxOwnRejectionsPerPredecessor
		late := make([]artifacts.VaultManifest, 0, sent)

		for index := range sent {
			late = append(late, successor(t, vlt.first,
				live.now.Add(-2*time.Hour+time.Duration(index)*time.Millisecond),
				map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)}))
		}

		// Each late version is stored and swept in turn, then every one of
		// them is announced again, the evicted ones included.
		for range 2 {
			for _, version := range late {
				live.invite(t, version)
				live.sweep(t, 10)
				require.LessOrEqual(t, live.rows(t, "vault_versions", "vault_id = $1", vlt.vaultID.UUID()), bound)
			}
		}

		require.Equal(t, bound, live.rows(t, "vault_versions", "vault_id = $1", vlt.vaultID.UUID()))
		require.Equal(t, bound, live.rows(t, "vault_invitations", "vault_id = $1", vlt.vaultID.UUID()))
		require.Equal(t, vault.MaxOwnRejectionsPerPredecessor,
			live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"))
		require.Equal(t, vault.MaxOwnRejectionsPerPredecessor, live.signer.calls())
		require.Len(t, live.rejectionEvents(t), vault.MaxOwnRejectionsPerPredecessor)
	})

	t.Run("newcomer proposals for vaults never seen", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)

		for range sent {
			path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)
			require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
			require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
		}

		require.Equal(t, vault.MaxUndecidedJoining, live.rows(t, "vaults", "state = 'joining'"))
		require.Equal(t, vault.MaxUndecidedJoining, live.rows(t, "vault_invitations", ""))
		require.Zero(t, live.rows(t, "audit_events", "vault_id IS NOT NULL"))
		require.Zero(t, live.rows(t, "vault_pending_lineages", ""))
	})

	t.Run("lineages for vaults never seen", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)

		for range sent {
			path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)
			require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
		}

		require.Equal(t, vault.MaxHeldLineages, live.rows(t, "vault_pending_lineages", ""))
		require.Zero(t, live.rows(t, "vaults", "state = 'joining'"))
	})

	t.Run("own decisions for a vault not marked as restored", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		vlt := live.memberVault(t)

		decisions := make([]artifact.Signed, 0, vault.MaxOwnDecisions)
		for range vault.MaxOwnDecisions {
			decisions = append(decisions, live.own(t, hashOf(uuid.NewString()), artifacts.DecisionAccepted))
		}

		require.Equal(t, vault.HandledAs(vault.HandlingIgnored), live.sendOwn(t, vlt.vaultID, decisions...))
		require.Zero(t, live.rows(t, "vault_hash_only_acceptances", ""))
		require.Empty(t, live.events(t))
	})
}

// A version the node stores without an invitation of its own -- here one a
// lineage made final -- is not offered again, and its delivery leaves no
// trace.
func TestAVersionStoredWithoutAnInvitationIsNotOfferedAgain(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	next := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	require.Equal(t, vault.HandlingLineageApplied,
		live.sendLineage(t, vlt.vaultID, rootEntry(vlt.first), live.entry(t, next)).Handling)

	before := live.snapshot(t)
	require.Equal(t, vault.DroppedFor(vault.DropReasonVersionStored), live.invite(t, next))
	require.Equal(t, before, live.snapshot(t))
}

// In a vault the node is joining, a proposal is stored only with what it
// rests on. An expired proposal judged on a held lineage of another branch
// follows a version the vault does not hold, so it is dropped and nothing
// changes: the stored proposal and its lineage stay. A lineage that arrives
// again for the stored proposal binds to it once more.
func TestAnExpiredProposalOnAVersionTheVaultDoesNotHoldIsDropped(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)

	branch := successor(t, path.root, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{path.y.id: path.w})
	branchLineage := []artifacts.LineageEntry{rootEntry(path.root), live.entry(t, branch)}
	late := successor(t, branch, live.now.Add(-2*time.Hour), map[uuid.UUID]chainHolder{path.w.id: live.self})

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, branchLineage...).Handling)

	before := live.snapshot(t)
	require.Equal(t, vault.DroppedFor(vault.DropReasonLineageNotHeld), live.invite(t, late))
	require.Equal(t, before, live.snapshot(t), "a dropped proposal changed what the vault holds")

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)

	lineage, bound := live.memory(t, path.vaultID).NewcomerLineage(path.proposal.Hash())
	require.True(t, bound, "the stored proposal lost its lineage")
	require.Equal(t, hashes(path.lineage), hashes(lineage))
}

// A newcomer joins a vault whose first version names seats like any other:
// the joining row keeps the first version with every participant's
// acceptance as the lineage brought them, and once its managers accepted the
// proposal and every participant's acceptance of it arrives, its chain is
// final up to the proposal, rebuilt from that root.
func TestANewcomerJoinsAVaultWhoseFirstVersionCarriesSeats(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.seatedJoinPath(t, uuid.Must(uuid.NewV7()))

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)

	row := live.vault(t, path.vaultID)
	require.Equal(t, vault.StateJoining, row.State)
	require.Equal(t, path.root.Hash(), row.VaultHash)
	require.NotNil(t, row.RootEntry, "the joining row dropped the acceptances of its first version")
	require.Equal(t, path.lineage[0].Canonical(), row.RootEntry.Canonical())

	live.managersAccept(t, live.invitationOf(t, path.proposal.Hash()))

	handled := live.notify(t, path.proposal, pairing.NoticeOutcomeAcceptedByAll,
		live.acceptedByAll(t, path.proposal)...)
	require.Contains(t, changesOf(handled), vault.ChainChangeMadeFinal)

	row = live.vault(t, path.vaultID)
	require.Equal(t, vault.StateJoined, row.State)
	require.Equal(t, uint64(2), row.FinalSequence)
	require.Equal(t, map[uint64]string{1: path.v1.Hash(), 2: path.proposal.Hash()}, live.finals(t, path.vaultID))
	require.Equal(t, path.lineage[0].Canonical(), row.RootEntry.Canonical())
}

// A joining node whose managers decided nothing takes a proposal resting on
// another first version: the row's first version and the acceptances kept
// with it change together.
func TestAJoiningRowReplacesItsRootEntryWithItsRoot(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vaultID := uuid.Must(uuid.NewV7())
	path := live.seatedJoinPath(t, vaultID)
	other := live.seatedJoinPath(t, vaultID)

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
	require.Equal(t, path.lineage[0].Canonical(), live.vault(t, path.vaultID).RootEntry.Canonical())

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, other.vaultID, other.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, other.proposal).Handling)

	row := live.vault(t, other.vaultID)
	require.Equal(t, other.root.Hash(), row.VaultHash)
	require.NotNil(t, row.RootEntry)
	require.Equal(t, other.lineage[0].Canonical(), row.RootEntry.Canonical(),
		"the row's first version changed without the acceptances kept with it")
}

// A member of a vault whose first version names seats keeps that version's
// acceptances from the first verified lineage that starts there, whether it
// repeats the chain or extends it. A later lineage whose first version
// carries other valid bytes -- a participant signed its acceptance twice --
// is taken as any other and changes nothing of what is kept.
func TestAMemberKeepsTheRootAcceptancesALineageBrings(t *testing.T) {
	t.Parallel()

	t.Run("a lineage equal to the chain", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		second, third := live.holder(t), live.holder(t)
		first := live.firstVersionWithSeats(t, uuid.Must(uuid.NewV7()), live.self, second, third)
		vaultID := live.acceptedVault(t, first)
		require.Nil(t, live.vault(t, vaultID).RootEntry, "the premise fails")

		root := live.entry(t, first)
		handled := live.sendLineage(t, vaultID, root)
		require.Equal(t, vault.HandlingLineageApplied, handled.Handling)
		require.Equal(t, []vault.ChainChange{vault.ChainChangeNothingChanged}, handled.Changes)

		kept := live.vault(t, vaultID).RootEntry
		require.NotNil(t, kept, "the member dropped the acceptances of its first version")
		require.Equal(t, root.Canonical(), kept.Canonical())

		before := live.snapshot(t)
		again := live.sendLineage(t, vaultID, resigned(t, root, second, live.now.Add(time.Second)))
		require.Equal(t, vault.HandlingLineageApplied, again.Handling)
		require.Equal(t, before, live.snapshot(t), "a second root entry replaced the first")
	})

	t.Run("a lineage that extends the chain", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		second, third := live.holder(t), live.holder(t)
		first := live.firstVersionWithSeats(t, uuid.Must(uuid.NewV7()), live.self, second, third)
		vaultID := live.acceptedVault(t, first)
		next := successor(t, first, live.now, map[uuid.UUID]chainHolder{third.id: live.holder(t)})

		root := live.entry(t, first)
		handled := live.sendLineage(t, vaultID, root, live.entry(t, next))
		require.Equal(t, vault.HandlingLineageApplied, handled.Handling)
		require.Equal(t, []vault.ChainChange{vault.ChainChangeMadeFinal}, handled.Changes)
		require.Equal(t, map[uint64]string{1: next.Hash()}, live.finals(t, vaultID))

		kept := live.vault(t, vaultID).RootEntry
		require.NotNil(t, kept)
		require.Equal(t, root.Canonical(), kept.Canonical())

		before := live.snapshot(t)
		again := live.sendLineage(t, vaultID, resigned(t, root, third, live.now.Add(time.Second)), live.entry(t, next))
		require.Equal(t, vault.HandlingLineageApplied, again.Handling)
		require.Equal(t, before, live.snapshot(t), "a second root entry replaced the first")
	})
}

// A verified lineage of a vault whose first version names seats stores
// nothing of it while the managers have not accepted that version, or after
// they rejected it.
func TestALineageBeforeTheDecisionStoresNoRootEntry(t *testing.T) {
	t.Parallel()

	for _, state := range []vault.State{vault.StateInvited, vault.StateRejected} {
		t.Run(string(state), func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			first := live.firstVersionWithSeats(t, uuid.Must(uuid.NewV7()), live.self, live.holder(t), live.holder(t))
			vaultID := live.decidedVault(t, first, state)

			before := live.snapshot(t)
			require.Equal(t, vault.DroppedFor(vault.DropReasonNotJoinable),
				live.sendLineage(t, vaultID, live.entry(t, first)))
			require.Equal(t, before, live.snapshot(t))
			require.Nil(t, live.vault(t, vaultID).RootEntry)
		})
	}
}

// A fork of a vault whose first version names seats is recorded whether or
// not the node holds that version's acceptances. A member that holds none
// answers a notice of a forking version by asking for the vault's lineage and
// stores nothing; the lineage that shows the fork brings the root's
// acceptances itself: the root is kept, and the conflict and the holders the
// fork removed are recorded. One whose root acceptances do not verify is
// dropped and stores nothing. Once the root is kept, a notice of a further
// fork is rebuilt into a lineage from it and records the conflict without
// asking for anything.
func TestAForkOfAVaultWithSeatsIsRecorded(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	second, third := live.holder(t), live.holder(t)
	first := live.firstVersionWithSeats(t, uuid.Must(uuid.NewV7()), live.self, second, third)
	vaultID := live.acceptedVault(t, first)
	next := successor(t, first, live.now, map[uuid.UUID]chainHolder{third.id: live.holder(t)})
	fork := successor(t, first, live.now.Add(-time.Second), map[uuid.UUID]chainHolder{second.id: live.holder(t)})

	live.invited(t, next)
	live.notify(t, next, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, next)...)
	require.Equal(t, map[uint64]string{1: next.Hash()}, live.finals(t, vaultID))

	live.requireNothingChanged(t, vault.HandledAs(vault.HandlingLineageRequested), fork,
		pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, fork)...)
	require.Equal(t, []ids.VaultID{vaultID}, live.requester.calls())

	before := live.snapshot(t)
	forged := live.forged(t, live.entry(t, first), second)
	require.Equal(t, vault.DroppedFor(vault.DropReasonUnverified),
		live.sendLineage(t, vaultID, forged, live.entry(t, fork)))
	require.Equal(t, before, live.snapshot(t), "a lineage whose root does not verify left a trace")
	require.Nil(t, live.vault(t, vaultID).RootEntry)

	root := live.entry(t, first)
	handled := live.sendLineage(t, vaultID, root, live.entry(t, fork))
	require.Equal(t, vault.HandlingLineageApplied, handled.Handling)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeConflictRecorded}, handled.Changes)
	require.Equal(t, 1, live.rows(t, "vault_conflicts", ""))
	require.Equal(t, map[uint64]string{1: next.Hash()}, live.finals(t, vaultID))
	require.Equal(t, signerIDs(second, third), removedIDs(live.memory(t, vaultID)))
	require.Len(t, live.reporter.calls(), 1)

	kept := live.vault(t, vaultID).RootEntry
	require.NotNil(t, kept, "the member dropped the acceptances of its first version")
	require.Equal(t, root.Canonical(), kept.Canonical())

	another := successor(t, first, live.now.Add(-2*time.Second), map[uuid.UUID]chainHolder{third.id: live.holder(t)})
	noticed := live.notify(t, another, pairing.NoticeOutcomeAcceptedByAll, live.acceptedByAll(t, another)...)
	require.Equal(t, vault.HandlingNoticeApplied, noticed.Handling)
	require.Equal(t, []vault.ChainChange{vault.ChainChangeConflictRecorded}, changesOf(noticed))
	require.Equal(t, 2, live.rows(t, "vault_conflicts", ""))
	require.Len(t, live.requester.calls(), 1, "a member holding the root asked for a lineage")
}

// The node's own acceptance of a stored version above the chain's depth is
// kept with that version's depth; one of a version whose invitation holds the
// managers' acceptance already is not kept a second time.
func TestAnOwnAcceptanceOfAStoredVersionKeepsItsDepth(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vlt := live.memberVault(t)
	pending := successor(t, vlt.first, live.now, map[uuid.UUID]chainHolder{vlt.c.id: live.holder(t)})
	accepted := successor(t, vlt.first, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{vlt.b.id: live.holder(t)})

	live.stored(t, pending, vault.VersionStatusPending)
	live.managersAccept(t, live.invited(t, accepted))
	live.markRestored(t, vlt.vaultID)

	require.Equal(t, vault.HandlingDecisionsApplied, live.sendOwn(t, vlt.vaultID,
		live.own(t, pending.Hash(), artifacts.DecisionAccepted),
		live.own(t, accepted.Hash(), artifacts.DecisionAccepted),
	).Handling)

	require.Equal(t, []vault.HashOnly{{VaultHash: pending.Hash(), Sequence: null.From(uint64(1))}},
		live.memory(t, vlt.vaultID).HashOnly)
}

// A joining node's new proposal on another lineage from the same first
// version gives up the undecided earlier proposal, and the lineage entries
// only that proposal reached go with it.
func TestANewProposalLetsTheEarlierLineageEntriesGo(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)

	branch := successor(t, path.root, live.now.Add(time.Millisecond),
		map[uuid.UUID]chainHolder{path.y.id: path.w})
	branchLineage := []artifacts.LineageEntry{rootEntry(path.root), live.entry(t, branch)}
	next := successor(t, branch, live.now, map[uuid.UUID]chainHolder{path.w.id: live.self})

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, branchLineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, next).Handling)

	memory := live.memory(t, path.vaultID)
	for _, gone := range []string{path.proposal.Hash(), path.v1.Hash()} {
		_, kept := storedVersionOf(memory, gone)
		require.False(t, kept, "the earlier proposal, or the entry only it reached, was kept")
	}

	lineage, ok := memory.NewcomerLineage(next.Hash())
	require.True(t, ok)
	require.Equal(t, hashes(branchLineage), hashes(lineage))
}

// nonCanonical is a signed decision with a trailing byte after its canonical
// fields: not the bytes the node signed, whatever a decoder makes of them.
func nonCanonical(t *testing.T, signed artifact.Signed) artifact.Signed {
	t.Helper()

	return artifact.Signed{
		Canonical: append(slices.Clone(signed.Canonical), 0x00), IdentitySignature: signed.IdentitySignature,
	}
}

// The node's own acceptance of a hash it knows nowhere is kept in each
// restored vault it was returned for; once the version arrives in one of
// them, only that vault's row takes its depth.
func TestAHashOnlyDepthIsFilledOnlyInItsOwnVault(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	own := live.memberVault(t)
	other := live.memberVault(t)
	live.markRestored(t, own.vaultID)
	live.markRestored(t, other.vaultID)

	later := successor(t, own.first, live.now, map[uuid.UUID]chainHolder{own.c.id: live.holder(t)})
	acceptance := live.own(t, later.Hash(), artifacts.DecisionAccepted)

	require.Equal(t, vault.HandlingDecisionsApplied, live.sendOwn(t, own.vaultID, acceptance).Handling)
	require.Equal(t, vault.HandlingDecisionsApplied, live.sendOwn(t, other.vaultID, acceptance).Handling)

	require.Equal(t, vault.HandlingHashOnlyUpdated, live.invite(t, later).Handling)

	require.Equal(t, []vault.HashOnly{{VaultHash: later.Hash(), Sequence: null.From(uint64(1))}},
		live.memory(t, own.vaultID).HashOnly)
	require.Equal(t, []vault.HashOnly{{VaultHash: later.Hash(), Sequence: null.Null[uint64]{}}},
		live.memory(t, other.vaultID).HashOnly, "another vault's row took the depth")
}

// A lineage whose binding a held lineage another unit is changing cannot
// complete keeps nothing it wrote: the lineage entries it bound again to the
// stored proposal are rolled back, the lineage held for the vault stays as it
// was, and the next delivery binds and holds it.
func TestALineageThatCannotBeHeldKeepsNothingItWrote(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)

	// A later delivery binds the entries again at a later instant, so a
	// binding the unit kept would show in the rows.
	live.now = live.now.Add(time.Minute)

	before := live.snapshot(t)

	// Another unit holds the lineage held for the vault until released.
	locked, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)

	go func() {
		done <- live.ownerUnit.Do(context.WithoutCancel(t.Context()), func(ctx context.Context) error {
			_, err := live.owner.Client(ctx).Exec(ctx,
				`SELECT 1 FROM vault_pending_lineages WHERE vault_id = $1 FOR UPDATE`, path.vaultID.UUID())
			close(locked)
			<-release

			return err
		})
	}()

	var once sync.Once

	unblock := func() error {
		once.Do(func() { close(release) })

		return <-done
	}

	// Released on every way out, so a failing assertion never leaves the
	// blocking unit holding a connection the database's teardown waits for.
	t.Cleanup(func() { once.Do(func() { close(release) }) })

	<-locked

	handled, err := live.service.Lineage(t.Context(), path.vaultID, path.lineage)

	require.NoError(t, unblock())
	require.NoError(t, err)

	busy := handled

	require.Equal(t, vault.DroppedFor(vault.DropReasonHeldLineageBusy), busy)
	require.Equal(t, before, live.snapshot(t), "a lineage that could not be held kept what it wrote")

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.NotEqual(t, before, live.snapshot(t), "the next delivery bound nothing again")

	_, bound := live.memory(t, path.vaultID).NewcomerLineage(path.proposal.Hash())
	require.True(t, bound, "the next delivery did not bind the lineage")
}

// A proposal that follows the node's own earlier proposal -- one its
// managers accepted and revoked, so it is decided and kept -- is never one
// the node joins through as a newcomer: the node already holds its seat in
// the version the proposal follows. It is refused before anything is
// written, so a lineage entry stored as a proposal of its own is never
// reached.
func TestAProposalOnTheNodesOwnProposalIsNotANewcomers(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)

	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
	live.managersAccept(t, live.invitationOf(t, path.proposal.Hash()))
	live.managersRevoke(t, live.invitationOf(t, path.proposal.Hash()))

	extended := append(slices.Clone(path.lineage), live.entry(t, path.proposal))
	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, extended...).Handling)

	after := successor(t, path.proposal, live.now, map[uuid.UUID]chainHolder{path.x.id: live.holder(t)})

	before := live.snapshot(t)
	refused := live.invite(t, after)
	require.Equal(t, vault.HandlingRefused, refused.Handling)
	require.Equal(t, vault.ReasonNewcomerMisnamed, refused.Reason)
	require.Equal(t, before, live.snapshot(t))
}

// joinRacer creates the vault's row in a transaction of its own just before
// the unit that found no row inserts one, as a concurrent unit would.
type joinRacer struct {
	vaultservice.ChainVaults

	race func()
}

func (r *joinRacer) InsertJoining(ctx context.Context, v *vault.Vault) (bool, error) {
	if r.race != nil {
		race := r.race
		r.race = nil
		race()
	}

	return r.ChainVaults.InsertJoining(ctx, v)
}

// When another unit creates a vault's row between this unit finding none and
// inserting it, the proposal is taken again in a unit of its own, on the row
// that is there now.
func TestAProposalRacedToTheVaultRowIsTakenAgain(t *testing.T) {
	t.Parallel()

	racer := &joinRacer{}
	live := newChainLive(t, withVaults(func(vaults vaultservice.ChainVaults) vaultservice.ChainVaults {
		racer.ChainVaults = vaults

		return racer
	}))
	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)
	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, path.vaultID, path.lineage...).Handling)

	racer.race = func() { live.joiningVault(t, path.root) }

	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)
	require.Equal(t, 1, live.rows(t, "vaults", "vault_id = $1", path.vaultID.UUID()))
	require.Equal(t, vault.VersionStatusPending, live.status(t, path.proposal.Hash()))
}
