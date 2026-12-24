package vault_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// hashOf names a version by a label: the memory compares hashes as the
// storage holds them and never recomputes one, so any well-formed value works.
func hashOf(label string) string {
	digest := sha256.Sum256([]byte(label))

	return "sha256:" + hex.EncodeToString(digest[:])
}

func storedAt() time.Time {
	return time.Date(2026, time.December, 2, 8, 0, 0, 0, time.UTC)
}

// laterVersion is a stored version with sequence 1 or more. Its manifest
// carries the same position, so the lineage entry built from it reads back
// as the version it stands for.
func laterVersion(hash string, sequence uint64, previous string, status vault.VersionStatus) vault.Version {
	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           uuid.Nil,
		Sequence:          sequence,
		PreviousVaultHash: previous,
		Change:            artifacts.ChangeReplacement,
	}
	version := vault.Version{
		VaultHash:         hash,
		Sequence:          sequence,
		PreviousVaultHash: previous,
		Manifest:          manifest,
		Status:            status,
		ReceivedAt:        storedAt(),
		StatusAt:          storedAt(),
		ExpiresAt:         storedAt().Add(time.Hour),
	}
	if status == vault.VersionStatusFinal || status == vault.VersionStatusProvisional {
		version.Entry = &artifacts.LineageEntry{Manifest: manifest}
	}
	if status == vault.VersionStatusWithdrawn {
		version.WithdrawalCause = null.From(vault.WithdrawalCauseRejected)
	}

	return version
}

func provisional(hash string, sequence uint64, previous, boundTo string) vault.Version {
	version := laterVersion(hash, sequence, previous, vault.VersionStatusProvisional)
	version.BoundTo = boundTo

	return version
}

func decision(label string) *vault.StoredAcceptance {
	return &vault.StoredAcceptance{
		Source:        vault.DecisionSourceManager,
		ArtifactBytes: []byte(label),
		ArtifactHash:  hashOf(label),
		DecidedAt:     storedAt(),
	}
}

func invitationFor(hash string, state vault.InvitationState) vault.Invitation {
	return vault.Invitation{
		VaultHash:  hash,
		Kind:       vault.InvitationKindReplacement,
		State:      state,
		ExpiresAt:  storedAt().Add(time.Hour),
		ReceivedAt: storedAt(),
		CreatedAt:  storedAt(),
		UpdatedAt:  storedAt(),
	}
}

func managerAccepted(hash string) vault.Invitation {
	invitation := invitationFor(hash, vault.InvitationStateAccepted)
	invitation.Manager = decision("accept " + hash)

	return invitation
}

// memberMemory is an accepted vault whose current final version is the
// first one, with the given later versions stored.
func memberMemory(versions ...vault.Version) vault.Memory {
	row := firstVersionRow(vault.StateAccepted)
	zero, _ := vault.VersionZero(row)

	return vault.Memory{Vault: row, Chain: []vault.Version{zero}, Versions: versions}
}

func TestLatestDecisionPrefersTheRevocation(t *testing.T) {
	t.Parallel()

	manager, node, revocation := decision("manager"), decision("node"), decision("revocation")

	cases := []struct {
		name       string
		invitation vault.Invitation
		want       *vault.StoredAcceptance
	}{
		{"no decision", vault.Invitation{}, nil},
		{"manager decision", vault.Invitation{Manager: manager}, manager},
		{"node rejection", vault.Invitation{NodeRejection: node}, node},
		{"node rejection over manager decision", vault.Invitation{Manager: manager, NodeRejection: node}, node},
		{"revocation over manager decision", vault.Invitation{Manager: manager, Revocation: revocation}, revocation},
		{"revocation over every other", vault.Invitation{
			Manager: manager, NodeRejection: node, Revocation: revocation,
		}, revocation},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Same(t, tc.want, tc.invitation.Latest())
		})
	}
}

// One live acceptance per previous version is what keeps the node from
// accepting two siblings. A query that drops an acceptance it cannot place
// would let the hub obtain a second one, so an acceptance whose version the
// memory cannot place counts on every previous version.
func TestLiveAcceptancesTable(t *testing.T) {
	t.Parallel()

	previous := hashOf("v0")
	proposal := hashOf("v1")
	other := hashOf("shared-sibling")

	revoked := managerAccepted(proposal)
	revoked.Revocation = decision("revoke")

	nodeRejected := invitationFor(proposal, vault.InvitationStateRejected)
	nodeRejected.NodeRejection = decision("node rejects")

	managerRejected := invitationFor(proposal, vault.InvitationStateRejected)
	managerRejected.Manager = decision("manager rejects")

	acceptedNoManagerColumns := invitationFor(proposal, vault.InvitationStateAccepted)

	pending := laterVersion(proposal, 1, previous, vault.VersionStatusPending)

	cases := []struct {
		name   string
		memory vault.Memory
		want   []vault.LiveAcceptance
	}{
		{
			name:   "manager-accepted, neither final nor withdrawn: live on its previous version",
			memory: withInvitations(memberMemory(pending), managerAccepted(proposal)),
			want:   liveOn(previous, proposal, vault.LiveKindInvitation),
		},
		{
			name:   "accepted, then revoked: not live",
			memory: withInvitations(memberMemory(pending), revoked),
			want:   nil,
		},
		{
			name: "accepted, and the version withdrawn: not live",
			memory: withInvitations(memberMemory(laterVersion(proposal, 1, previous, vault.VersionStatusWithdrawn)),
				managerAccepted(proposal)),
			want: nil,
		},
		{
			name: "accepted, and the version final: not live",
			memory: withInvitations(memberMemory(laterVersion(proposal, 1, previous, vault.VersionStatusFinal)),
				managerAccepted(proposal)),
			want: nil,
		},
		{
			name:   "node-rejected: not live",
			memory: withInvitations(memberMemory(pending), nodeRejected),
			want:   nil,
		},
		{
			name:   "manager-rejected: not live",
			memory: withInvitations(memberMemory(pending), managerRejected),
			want:   nil,
		},
		{
			name:   "undecided: not live",
			memory: withInvitations(memberMemory(pending), invitationFor(proposal, vault.InvitationStatePending)),
			want:   nil,
		},
		{
			name: "removal record: live on its previous version",
			memory: func() vault.Memory {
				memory := memberMemory(laterVersion(other, 1, previous, vault.VersionStatusRemovalOffer))
				memory.Removals = []vault.RemovalRecord{{
					PreviousVaultHash: previous, RemovingVaultHash: other, RecordedAt: storedAt(),
				}}

				return memory
			}(),
			want: liveOn(previous, other, vault.LiveKindRemovalRecord),
		},
		{
			name: "hash-only: live on every previous version",
			memory: func() vault.Memory {
				memory := memberMemory()
				memory.HashOnly = []vault.HashOnly{{VaultHash: other, Sequence: null.Null[uint64]{}}}

				return memory
			}(),
			want: liveOn("", other, vault.LiveKindHashOnly),
		},
		{
			name:   "accepted, its version not stored: live on every previous version",
			memory: withInvitations(memberMemory(), managerAccepted(proposal)),
			want:   liveOn("", proposal, vault.LiveKindInvitation),
		},
		{
			name: "accepted, its version stored twice: live on every previous version",
			memory: withInvitations(
				memberMemory(pending, laterVersion(proposal, 1, previous, vault.VersionStatusFinal)),
				managerAccepted(proposal)),
			want: liveOn("", proposal, vault.LiveKindInvitation),
		},
		{
			name: "the same version accepted on two invitations: each acceptance counts",
			memory: withInvitations(memberMemory(pending),
				managerAccepted(proposal), managerAccepted(proposal)),
			want: append(liveOn(previous, proposal, vault.LiveKindInvitation),
				liveOn(previous, proposal, vault.LiveKindInvitation)...),
		},
		{
			name:   "derived state accepted without the manager columns: still live",
			memory: withInvitations(memberMemory(pending), acceptedNoManagerColumns),
			want:   liveOn(previous, proposal, vault.LiveKindInvitation),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, tc.memory.LiveAcceptances())
		})
	}
}

func liveOn(previous, hash string, kind vault.LiveKind) []vault.LiveAcceptance {
	return []vault.LiveAcceptance{{PreviousVaultHash: previous, VaultHash: hash, Kind: kind}}
}

func withInvitations(memory vault.Memory, invitations ...vault.Invitation) vault.Memory {
	memory.Invitations = invitations

	return memory
}

func TestWithdrawnForNode(t *testing.T) {
	t.Parallel()

	previous := hashOf("v0")
	proposal := hashOf("v1")
	stored := func(status vault.VersionStatus) vault.Version {
		return laterVersion(proposal, 1, previous, status)
	}

	revoked := managerAccepted(proposal)
	revoked.Revocation = decision("revoke")

	rejectedFirst := firstVersionRow(vault.StateRejected)
	undeclaredFirst := firstVersionRow("bogus")
	joiningRoot := firstVersionRow(vault.StateJoining)
	invitedFirst := firstVersionRow(vault.StateInvited)

	cases := []struct {
		name   string
		memory vault.Memory
		hash   string
		want   bool
	}{
		{"pending version", memberMemory(stored(vault.VersionStatusPending)), proposal, false},
		{"withdrawn version", memberMemory(stored(vault.VersionStatusWithdrawn)), proposal, true},
		{
			"accepted version whose acceptance was revoked",
			withInvitations(memberMemory(stored(vault.VersionStatusPending)), revoked),
			proposal, true,
		},
		{
			"accepted version, not revoked",
			withInvitations(memberMemory(stored(vault.VersionStatusPending)), managerAccepted(proposal)),
			proposal, false,
		},
		{"final version", memberMemory(stored(vault.VersionStatusFinal)), proposal, false},
		{"a version the memory does not hold", memberMemory(), proposal, false},
		{
			"a version stored twice",
			memberMemory(stored(vault.VersionStatusPending), stored(vault.VersionStatusPending)),
			proposal, true,
		},
		{"a rejected first version", vault.Memory{Vault: rejectedFirst}, rejectedFirst.VaultHash, true},
		{
			"a first version in an undeclared state",
			vault.Memory{Vault: undeclaredFirst}, undeclaredFirst.VaultHash, true,
		},
		{"an accepted first version", memberMemory(), firstVersionRow(vault.StateAccepted).VaultHash, false},
		{"the root a joining vault holds", vault.Memory{Vault: joiningRoot}, joiningRoot.VaultHash, false},
		{"an invited first version", vault.Memory{Vault: invitedFirst}, invitedFirst.VaultHash, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, tc.memory.WithdrawnForNode(tc.hash))
		})
	}
}

// The current final version is the end of an unbroken chain that starts at
// the vault row and reaches exactly the depth the row records. Anything else
// is storage the memory does not understand, and it answers that the node has
// no current final version rather than guess one.
func TestCurrentFinalIsTheEndOfAnUnbrokenChain(t *testing.T) {
	t.Parallel()

	row := firstVersionRow(vault.StateAccepted)
	zero, _ := vault.VersionZero(row)
	first := laterVersion(hashOf("v1"), 1, zero.VaultHash, vault.VersionStatusFinal)
	second := laterVersion(hashOf("v2"), 2, first.VaultHash, vault.VersionStatusFinal)
	strayLink := laterVersion(hashOf("v2"), 2, hashOf("elsewhere"), vault.VersionStatusFinal)
	deepLink := laterVersion(hashOf("v1"), 2, zero.VaultHash, vault.VersionStatusFinal)
	pendingLink := laterVersion(hashOf("v1"), 1, zero.VaultHash, vault.VersionStatusPending)
	rival := laterVersion(hashOf("v1-rival"), 1, zero.VaultHash, vault.VersionStatusFinal)

	memoryOf := func(
		state vault.State, finalSequence uint64, links []vault.Version, stored ...vault.Version,
	) vault.Memory {
		copied := *row
		copied.State = state
		copied.FinalSequence = finalSequence

		return vault.Memory{Vault: &copied, Chain: links, Versions: stored}
	}
	chain := func(links ...vault.Version) []vault.Version { return links }

	accepted, joined := vault.StateAccepted, vault.StateJoined

	cases := []struct {
		name   string
		memory vault.Memory
		want   string
	}{
		{"the first version", memoryOf(accepted, 0, chain(zero)), zero.VaultHash},
		{"a later version", memoryOf(accepted, 2, chain(zero, first, second), first, second), second.VaultHash},
		{"a joined vault", memoryOf(joined, 1, chain(zero, first), first), first.VaultHash},
		{"a joined vault whose chain ends at the lineage root", memoryOf(joined, 0, chain(zero)), ""},
		{"two final versions at one depth", memoryOf(accepted, 1, chain(zero, first), first, rival), ""},
		{"no vault row", vault.Memory{Chain: chain(zero)}, ""},
		{"a vault off the chain", memoryOf(vault.StateInvited, 0, chain(zero)), ""},
		{"a joining vault", memoryOf(vault.StateJoining, 0, chain(zero)), ""},
		{"an empty chain", memoryOf(accepted, 0, nil), ""},
		{"a chain shorter than the recorded depth", memoryOf(accepted, 2, chain(zero, first), first), ""},
		{
			"a chain longer than the recorded depth",
			memoryOf(accepted, 1, chain(zero, first, second), first, second), "",
		},
		{"a chain that does not start at the vault row", memoryOf(accepted, 0, chain(first)), ""},
		{"a broken link", memoryOf(accepted, 2, chain(zero, first, strayLink), first, strayLink), ""},
		{"a link out of sequence", memoryOf(accepted, 1, chain(zero, deepLink), deepLink), ""},
		{"a link that is not final", memoryOf(accepted, 1, chain(zero, pendingLink), pendingLink), ""},
		{"a chain link the stored versions do not hold", memoryOf(accepted, 1, chain(zero, first)), ""},
		{"a chain link stored as another status", memoryOf(accepted, 1, chain(zero, first), pendingLink), ""},
		{"a stored final version off the chain", memoryOf(accepted, 1, chain(zero, first), first, second), ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			current, ok := tc.memory.CurrentFinal()

			require.Equal(t, tc.want != "", ok)
			require.Equal(t, tc.want, current.VaultHash)
		})
	}
}

// A newcomer's lineage is read back from the provisional rows the proposals
// share: each proposal's walk returns its own path to the root the vault row
// holds, whichever proposal a shared row was last bound to.
func TestNewcomerLineageWalksBackFromTheProposal(t *testing.T) {
	t.Parallel()

	row := firstVersionRow(vault.StateJoining)
	root := row.VaultHash
	shared := provisional(hashOf("shared"), 1, root, hashOf("proposal-b"))
	forkA := provisional(hashOf("forkA"), 2, shared.VaultHash, hashOf("proposal-a"))
	forkB := provisional(hashOf("forkB"), 2, shared.VaultHash, hashOf("proposal-b"))
	proposalA := laterVersion(hashOf("proposal-a"), 3, forkA.VaultHash, vault.VersionStatusPending)
	proposalB := laterVersion(hashOf("proposal-b"), 3, forkB.VaultHash, vault.VersionStatusPending)
	proposalC := laterVersion(hashOf("proposal-c"), 2, shared.VaultHash, vault.VersionStatusPending)
	proposalD := laterVersion(hashOf("proposal-d"), 1, root, vault.VersionStatusPending)
	stored := []vault.Version{shared, forkA, forkB, proposalA, proposalB, proposalC, proposalD}

	joining := func(versions ...vault.Version) vault.Memory {
		return vault.Memory{Vault: row, Versions: versions}
	}

	rootEntry := artifacts.LineageEntry{Manifest: row.Manifest}

	cases := []struct {
		name     string
		memory   vault.Memory
		proposal string
		want     []vault.Version // the provisional rows after the root, in order
		ok       bool
	}{
		{"through the first fork", joining(stored...), proposalA.VaultHash, []vault.Version{shared, forkA}, true},
		{"through the second fork", joining(stored...), proposalB.VaultHash, []vault.Version{shared, forkB}, true},
		{"from the shared row", joining(stored...), proposalC.VaultHash, []vault.Version{shared}, true},
		{"straight from the root", joining(stored...), proposalD.VaultHash, nil, true},
		{"a proposal not stored", joining(stored...), hashOf("unknown"), nil, false},
		{"a provisional row is no proposal", joining(stored...), forkA.VaultHash, nil, false},
		{"a missing row breaks the walk", joining(shared, proposalA), proposalA.VaultHash, nil, false},
		{
			"a row stored twice breaks the walk",
			joining(shared, forkA, forkA, proposalA), proposalA.VaultHash, nil, false,
		},
		{
			"a proposal stored twice",
			joining(shared, forkA, proposalA, proposalA), proposalA.VaultHash, nil, false,
		},
		{
			"a row out of sequence breaks the walk",
			joining(shared, provisional(hashOf("forkA"), 1, shared.VaultHash, proposalA.VaultHash), proposalA),
			proposalA.VaultHash, nil, false,
		},
		{
			"a row that is not provisional breaks the walk",
			joining(shared, laterVersion(hashOf("forkA"), 2, shared.VaultHash, vault.VersionStatusPending), proposalA),
			proposalA.VaultHash, nil, false,
		},
		{
			"a provisional row without its entry breaks the walk",
			joining(shared, func() vault.Version {
				broken := forkA
				broken.Entry = nil

				return broken
			}(), proposalA),
			proposalA.VaultHash, nil, false,
		},
		{
			"a walk that passes the root's depth without reaching it",
			joining(
				provisional(hashOf("shared"), 1, hashOf("another root"), proposalA.VaultHash),
				forkA, proposalA,
			),
			proposalA.VaultHash, nil, false,
		},
		{
			"a walk that reaches the root too early",
			joining(provisional(hashOf("forkA"), 2, root, proposalA.VaultHash), proposalA),
			proposalA.VaultHash, nil, false,
		},
		{
			"a proposal claiming the first position",
			joining(laterVersion(hashOf("zero"), 0, root, vault.VersionStatusPending)),
			hashOf("zero"), nil, false,
		},
		{
			"a vault that is not joining",
			vault.Memory{Vault: firstVersionRow(vault.StateJoined), Versions: stored},
			proposalA.VaultHash, nil, false,
		},
		{"no vault row", vault.Memory{Versions: stored}, proposalA.VaultHash, nil, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			lineage, ok := tc.memory.NewcomerLineage(tc.proposal)

			require.Equal(t, tc.ok, ok)
			if !tc.ok {
				require.Nil(t, lineage)

				return
			}

			want := []artifacts.LineageEntry{rootEntry}
			for _, version := range tc.want {
				want = append(want, *version.Entry)
			}
			require.Equal(t, want, lineage)
		})
	}
}

func TestHasManagerDecision(t *testing.T) {
	t.Parallel()

	proposal := hashOf("v1")

	nodeRejected := invitationFor(proposal, vault.InvitationStateRejected)
	nodeRejected.NodeRejection = decision("node rejects")

	managerRejected := invitationFor(proposal, vault.InvitationStateRejected)
	managerRejected.Manager = decision("manager rejects")

	revoked := managerAccepted(proposal)
	revoked.Revocation = decision("revoke")

	joining := func(invitations ...vault.Invitation) vault.Memory {
		return vault.Memory{Vault: firstVersionRow(vault.StateJoining), Invitations: invitations}
	}

	decidedFirst := firstVersionRow(vault.StateRejected)
	decidedFirst.Acceptance = decision("first version rejected")

	cases := []struct {
		name   string
		memory vault.Memory
		want   bool
	}{
		{"no invitation", joining(), false},
		{"an undecided invitation", joining(invitationFor(proposal, vault.InvitationStatePending)), false},
		{"an expired invitation", joining(invitationFor(proposal, vault.InvitationStateExpired)), false},
		{"only the node's own rejection", joining(nodeRejected), false},
		{"a manager acceptance", joining(managerAccepted(proposal)), true},
		{"a manager rejection", joining(managerRejected), true},
		{"a revoked acceptance", joining(revoked), true},
		{
			"a derived acceptance without the manager columns",
			joining(invitationFor(proposal, vault.InvitationStateAccepted)), true,
		},
		{"a decision among undecided invitations", joining(nodeRejected, managerAccepted(proposal)), true},
		{"the managers' decision on the first version", vault.Memory{Vault: decidedFirst}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, tc.memory.HasManagerDecision())
		})
	}
}

func TestIsRemoved(t *testing.T) {
	t.Parallel()

	removed := ids.NewSignerID()
	memory := vault.Memory{Removed: []vault.RemovedParticipant{{
		SignerID:              removed,
		IdentityFingerprint:   fingerprintOf(removed.UUID(), "identity"),
		EncryptionFingerprint: fingerprintOf(removed.UUID(), "encryption"),
		RemovedByVaultHash:    hashOf("v1"),
	}}}

	require.True(t, memory.IsRemoved(removed))
	require.False(t, memory.IsRemoved(ids.NewSignerID()))
	require.False(t, vault.Memory{}.IsRemoved(removed))
}

// A newcomer to a vault whose first version names seats rebuilds a lineage
// that verifies only with the acceptances stored for that first version:
// without them the root of the lineage fails the core's check.
func TestANewcomerLineageOfAFormatTwoRootVerifies(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	created, rootEntry := who.firstWithSeats(t)
	proposed := valid(t, created, seats{artifacts.NewSeat(signer(holderC)): who.member(newcomerD)})
	proposal := storedVersion(proposed, vault.VersionStatusPending)

	for _, tc := range []struct {
		name     string
		entry    *artifacts.LineageEntry
		verifies bool
	}{
		{"with the stored root entry", &rootEntry, true},
		{"without it", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			memory := vault.Memory{
				Vault: rowOf(vault.StateJoining, created, tc.entry), Versions: []vault.Version{proposal},
			}

			lineage, ok := memory.NewcomerLineage(proposed.Hash())
			require.True(t, ok)
			require.Len(t, lineage, 1)
			require.Equal(t, created, lineage[0].Manifest)

			err := artifacts.VerifyLineage(append(lineage, who.entry(t, proposed)))
			if tc.verifies {
				require.NoError(t, err)
				require.Equal(t, rootEntry.Canonical(), lineage[0].Canonical())

				return
			}

			require.Error(t, err)
		})
	}
}
