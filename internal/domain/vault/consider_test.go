package vault_test

import (
	"crypto/rand"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// More fixed public test identities, in ascending order after the ones the
// signing-loss tests declare: two more holders for vaults of four and five
// participants, and three more newcomers.
const (
	considerVault = "01993c3c-0000-7000-8000-0000000000d0"
	fourthHolder  = "01993c3c-0000-7000-8000-0000000000a4"
	fifthHolder   = "01993c3c-0000-7000-8000-0000000000a5"
	newcomerF     = "01993c3c-0000-7000-8000-0000000000b3"
	newcomerG     = "01993c3c-0000-7000-8000-0000000000b4"
	newcomerH     = "01993c3c-0000-7000-8000-0000000000b5"
)

// proposalCreated is when every proposal below was created, unless a case
// moves it; its window is one day and the node's clock reads one hour later.
func proposalCreated() time.Time { return time.Date(2026, time.December, 10, 12, 0, 0, 0, time.UTC) }

func considerNow() time.Time { return proposalCreated().Add(time.Hour) }

const day = 24 * time.Hour

// cast holds an identity key generated at test time for every participant,
// so the acceptances of a lineage built from them verify. Nothing of it
// outlives the test.
type cast struct {
	keys map[uuid.UUID]identity.PrivateKey
	pubs map[uuid.UUID]identity.PublicKey
}

// seats names the new holder of each seat that changes.
type seats = map[string]artifacts.Participant

func newCast(t *testing.T) *cast {
	t.Helper()

	who := &cast{keys: map[uuid.UUID]identity.PrivateKey{}, pubs: map[uuid.UUID]identity.PublicKey{}}
	for _, id := range []string{
		holderA, holderB, holderC, fourthHolder, fifthHolder,
		newcomerD, newcomerE, newcomerF, newcomerG, newcomerH,
	} {
		pub, priv, err := identity.Generate(rand.Reader)
		require.NoError(t, err)

		who.keys[signer(id)] = priv
		who.pubs[signer(id)] = pub
	}

	return who
}

// member is the participant id as every version below names it, with no
// seat: the builders set it.
func (c *cast) member(id string) artifacts.Participant {
	return artifacts.Participant{
		SignerID:                 signer(id),
		Seat:                     "",
		IdentityKeyFingerprint:   c.pubs[signer(id)].Fingerprint(),
		EncryptionKeyFingerprint: fingerprintOf(signer(id), "encryption"),
	}
}

func (c *cast) self(id string) vault.Self {
	participant := c.member(id)

	return vault.Self{
		SignerID:              ids.SignerID(participant.SignerID),
		IdentityFingerprint:   participant.IdentityKeyFingerprint,
		EncryptionFingerprint: participant.EncryptionKeyFingerprint,
	}
}

func threshold(needed int, holders ...string) accessrule.Rule {
	optional := make([]uuid.UUID, 0, len(holders))
	for _, holder := range holders {
		optional = append(optional, signer(holder))
	}

	return accessrule.Rule{Required: nil, Optional: optional, Threshold: needed}
}

// first is a first-layout version of the vault held by holders under rule,
// created two days before the proposals.
func (c *cast) first(t *testing.T, rule accessrule.Rule, holders ...string) artifacts.VaultManifest {
	t.Helper()

	participants := make([]artifacts.Participant, 0, len(holders))
	for _, holder := range holders {
		participants = append(participants, c.member(holder))
	}

	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion1,
		VaultID:           signer(considerVault),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            "",
		Participants:      participants,
		AccessRule:        rule,
		CreatedAtUnixMs:   proposalCreated().Add(-2 * day).UnixMilli(),
		ExpiresAtUnixMs:   proposalCreated().Add(-day).UnixMilli(),
	}
	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	return manifest
}

// next is the version after previous: every seat keeps its holder unless
// holders names another participant for it, and the access rule follows each
// seat to its holder. It is created at proposalCreated with a one-day window.
// It is not validated, so a case can build a version the core refuses.
func next(previous artifacts.VaultManifest, holders seats) artifacts.VaultManifest {
	byOldID := make(map[uuid.UUID]uuid.UUID, len(previous.Participants))
	participants := make([]artifacts.Participant, 0, len(previous.Participants))

	for _, held := range previous.Participants {
		seat, _ := previous.SeatOf(held.SignerID)

		holder := held
		if replacement, replaced := holders[seat]; replaced {
			holder = replacement
		}

		holder.Seat = seat
		byOldID[held.SignerID] = holder.SignerID
		participants = append(participants, holder)
	}

	slices.SortFunc(participants, func(a, b artifacts.Participant) int {
		return strings.Compare(a.SignerID.String(), b.SignerID.String())
	})

	translate := func(list []uuid.UUID) []uuid.UUID {
		if len(list) == 0 {
			return nil
		}

		out := make([]uuid.UUID, 0, len(list))
		for _, id := range list {
			out = append(out, byOldID[id])
		}

		slices.SortFunc(out, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })

		return out
	}

	return artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           previous.VaultID,
		Sequence:          previous.Sequence + 1,
		PreviousVaultHash: previous.Hash(),
		Change:            artifacts.ChangeReplacement,
		Participants:      participants,
		AccessRule: accessrule.Rule{
			Required:  translate(previous.AccessRule.Required),
			Optional:  translate(previous.AccessRule.Optional),
			Threshold: previous.AccessRule.Threshold,
		},
		CreatedAtUnixMs: proposalCreated().UnixMilli(),
		ExpiresAtUnixMs: proposalCreated().Add(day).UnixMilli(),
	}
}

// valid is next for a version the core accepts.
func valid(
	t *testing.T, previous artifacts.VaultManifest, holders seats,
) artifacts.VaultManifest {
	t.Helper()

	manifest := next(previous, holders)
	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	return manifest
}

// sibling is manifest created a second later, so it is another version with
// the same holders.
func sibling(manifest artifacts.VaultManifest) artifacts.VaultManifest {
	manifest.CreatedAtUnixMs += 1000
	manifest.ExpiresAtUnixMs += 1000

	return manifest
}

func windowed(manifest artifacts.VaultManifest, created time.Time, window time.Duration) artifacts.VaultManifest {
	manifest.CreatedAtUnixMs = created.UnixMilli()
	manifest.ExpiresAtUnixMs = created.Add(window).UnixMilli()

	return manifest
}

func seated(participant artifacts.Participant, seat string) artifacts.Participant {
	participant.Seat = seat

	return participant
}

// entry is manifest with an acceptance by each of its participants, signed
// with the keys of the cast, as a verified lineage carries it.
func (c *cast) entry(t *testing.T, manifest artifacts.VaultManifest) artifacts.LineageEntry {
	t.Helper()

	decisions := make([]artifacts.SignedVaultDecision, 0, len(manifest.Participants))
	for _, participant := range manifest.Participants {
		acceptance, err := artifacts.NewVaultAcceptance(c.keys[participant.SignerID], manifest.Hash(),
			participant.SignerID, artifacts.DecisionAccepted, manifest.CreatedAtUnixMs+1)
		require.NoError(t, err)

		decisions = append(decisions, artifacts.SignedVaultDecision{
			Acceptance: acceptance, IdentityPublicKey: c.pubs[participant.SignerID],
		})
	}

	return artifacts.LineageEntry{Manifest: manifest, Acceptances: decisions}
}

func finalVersion(manifest artifacts.VaultManifest) vault.Version {
	version := storedVersion(manifest, vault.VersionStatusFinal)
	version.Entry = &artifacts.LineageEntry{Manifest: manifest, Acceptances: nil}

	return version
}

func storedVersion(manifest artifacts.VaultManifest, status vault.VersionStatus) vault.Version {
	return vault.Version{
		VaultID:           ids.VaultID(manifest.VaultID),
		VaultHash:         manifest.Hash(),
		Sequence:          manifest.Sequence,
		PreviousVaultHash: manifest.PreviousVaultHash,
		Manifest:          manifest,
		Status:            status,
		ExpiresAt:         time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(),
		ReceivedAt:        storedAt(),
		StatusAt:          storedAt(),
	}
}

func knownFrom(manifest artifacts.VaultManifest, origin vault.KnownOrigin) []vault.KnownParticipant {
	known := make([]vault.KnownParticipant, 0, len(manifest.Participants))
	for _, participant := range manifest.Participants {
		seat, _ := manifest.SeatOf(participant.SignerID)
		entry := vault.KnownParticipant{
			SignerID:              ids.SignerID(participant.SignerID),
			IdentityFingerprint:   participant.IdentityKeyFingerprint,
			EncryptionFingerprint: participant.EncryptionKeyFingerprint,
			Seat:                  seat,
			Origin:                origin,
			SourceVaultHash:       manifest.Hash(),
		}
		if origin == vault.KnownOriginAcceptedProposal {
			entry.PreviousVaultHash = manifest.PreviousVaultHash
		}

		known = append(known, entry)
	}

	return known
}

// removedIn lists the holders of previous that version replaces.
func removedIn(previous, version artifacts.VaultManifest) []vault.RemovedParticipant {
	var removed []vault.RemovedParticipant

	for _, held := range previous.Participants {
		seat, _ := previous.SeatOf(held.SignerID)
		holder, _ := version.HolderOf(seat)
		if holder.SignerID == held.SignerID {
			continue
		}

		removed = append(removed, vault.RemovedParticipant{
			SignerID:              ids.SignerID(held.SignerID),
			IdentityFingerprint:   held.IdentityKeyFingerprint,
			EncryptionFingerprint: held.EncryptionKeyFingerprint,
			RemovedByVaultHash:    version.Hash(),
		})
	}

	return removed
}

// chainMemory is the node's memory of a vault whose chain of final versions
// is chain, as the storage holds it: every participant of the chain known,
// every holder a chain version replaced removed.
func chainMemory(chain ...artifacts.VaultManifest) vault.Memory {
	row := &vault.Vault{
		VaultID:       ids.VaultID(chain[0].VaultID),
		State:         vault.StateAccepted,
		VaultHash:     chain[0].Hash(),
		Manifest:      chain[0],
		ReceivedAt:    storedAt(),
		ExpiresAt:     storedAt().Add(time.Hour),
		CreatedAt:     storedAt(),
		UpdatedAt:     storedAt(),
		FinalSequence: uint64(len(chain) - 1),
		Membership:    vault.MembershipMember,
	}
	zero, _ := vault.VersionZero(row)

	memory := vault.Memory{Vault: row, Chain: []vault.Version{zero}}
	memory.Known = append(memory.Known, knownFrom(chain[0], vault.KnownOriginChain)...)

	for index := 1; index < len(chain); index++ {
		final := finalVersion(chain[index])
		memory.Chain = append(memory.Chain, final)
		memory.Versions = append(memory.Versions, final)
		memory.Known = append(memory.Known, knownFrom(chain[index], vault.KnownOriginChain)...)
		memory.Removed = append(memory.Removed, removedIn(chain[index-1], chain[index])...)
	}

	return memory
}

func joinedMemory(chain ...artifacts.VaultManifest) vault.Memory {
	memory := chainMemory(chain...)
	memory.Vault.State = vault.StateJoined

	return memory
}

// joiningMemory is a vault the node is joining: the row holds the root of the
// lineage that led it to a proposal, and nothing is on its chain yet.
func joiningMemory(root artifacts.VaultManifest) vault.Memory {
	return vault.Memory{Vault: &vault.Vault{
		VaultID:    ids.VaultID(root.VaultID),
		State:      vault.StateJoining,
		VaultHash:  root.Hash(),
		Manifest:   root,
		ReceivedAt: storedAt(),
		ExpiresAt:  storedAt().Add(time.Hour),
		CreatedAt:  storedAt(),
		UpdatedAt:  storedAt(),
		Membership: vault.MembershipMember,
	}}
}

// proposed stores manifest with status and, when invitation is set, its
// invitation.
func proposed(
	memory vault.Memory, manifest artifacts.VaultManifest, status vault.VersionStatus, invitations ...vault.Invitation,
) vault.Memory {
	memory.Versions = append(slices.Clone(memory.Versions), storedVersion(manifest, status))
	memory.Invitations = append(slices.Clone(memory.Invitations), invitations...)

	return memory
}

// acceptedBy stores manifest pending, accepted by the managers, with its
// participants known from that acceptance.
func acceptedBy(memory vault.Memory, manifest artifacts.VaultManifest, status vault.VersionStatus) vault.Memory {
	memory = proposed(memory, manifest, status, managerAccepted(manifest.Hash()))
	memory.Known = append(slices.Clone(memory.Known), knownFrom(manifest, vault.KnownOriginAcceptedProposal)...)

	return memory
}

func revokedBy(memory vault.Memory, manifest artifacts.VaultManifest) vault.Memory {
	invitation := managerAccepted(manifest.Hash())
	invitation.Revocation = decision("revoke " + manifest.Hash())

	memory = proposed(memory, manifest, vault.VersionStatusPending, invitation)
	memory.Known = append(slices.Clone(memory.Known), knownFrom(manifest, vault.KnownOriginAcceptedProposal)...)

	return memory
}

func managerRejected(hash string) vault.Invitation {
	invitation := invitationFor(hash, vault.InvitationStateRejected)
	invitation.Manager = decision("reject " + hash)

	return invitation
}

func nodeRejected(hash string) vault.Invitation {
	invitation := invitationFor(hash, vault.InvitationStateRejected)
	invitation.NodeRejection = decision("node rejects " + hash)

	return invitation
}

type considerCase struct {
	name    string
	in      vault.ConsiderInput
	outcome vault.Outcome
	reason  vault.Reason
}

func member(memory vault.Memory, manifest artifacts.VaultManifest, self vault.Self) vault.ConsiderInput {
	return vault.ConsiderInput{Memory: memory, Proposed: manifest, Lineage: nil, Self: self, Now: considerNow()}
}

func newcomer(
	memory vault.Memory, manifest artifacts.VaultManifest, lineage []artifacts.LineageEntry, self vault.Self,
) vault.ConsiderInput {
	return vault.ConsiderInput{Memory: memory, Proposed: manifest, Lineage: lineage, Self: self, Now: considerNow()}
}

func at(in vault.ConsiderInput, now time.Time) vault.ConsiderInput {
	in.Now = now

	return in
}

func runConsiderCases(t *testing.T, cases []considerCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			verdict := vault.Consider(tc.in)
			require.Equal(t, tc.outcome, verdict.Outcome, "reason %q", verdict.Reason)
			require.Equal(t, tc.reason, verdict.Reason)

			if tc.outcome != vault.OutcomeConsidered && tc.outcome != vault.OutcomeExpiredOnly {
				require.Nil(t, verdict.Removed, "only a version shown to the managers names what it changes")
				require.Nil(t, verdict.Newcomers, "only a version shown to the managers names what it changes")
			}
		})
	}
}

// Every way a hub could change who holds the vault through a later version
// is refused on the node's own memory, in the order the rules are evaluated:
// the first rule that fails decides.
func TestConsider(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	self := who.self(holderA)

	ver0 := who.first(t, twoOfThree(), holderA, holderB, holderC)
	seatA, seatB, seatC := seatOf(t, ver0, holderA), seatOf(t, ver0, holderB), seatOf(t, ver0, holderC)

	replaceC := valid(t, ver0, seats{seatC: who.member(newcomerD)})
	base := chainMemory(ver0)

	// The chain V0..V3: C, then B, then E replaced.
	ver1 := valid(t, ver0, seats{seatC: who.member(newcomerD)})
	ver2 := valid(t, ver1, seats{seatB: who.member(newcomerE)})
	ver3 := valid(t, ver2, seats{seatB: who.member(newcomerF)})
	cReturnsAtV4 := valid(t, ver3, seats{seatB: who.member(holderC)})

	reusesC := who.member(newcomerE)
	reusesC.IdentityKeyFingerprint = who.member(holderC).IdentityKeyFingerprint

	repeatsA := who.member(newcomerD)
	repeatsA.EncryptionKeyFingerprint = who.member(holderA).IdentityKeyFingerprint

	// V1 is stored but the node never saw it become final; the next
	// proposal follows it.
	onStoredV1 := valid(t, ver1, seats{seatB: who.member(newcomerE)})

	otherVault := replaceC
	otherVault.VaultID = signer(atRiskVault)
	require.NoError(t, otherVault.Validate())

	// E known as accepted exactly on C's seat after V0, and once more in a
	// way that does not exempt it: each row fails through that match alone.
	eHere := who.member(newcomerE)
	exactlyHere := knownAs(eHere, seatC, vault.KnownOriginAcceptedProposal, ver0.Hash())
	otherSeat := knownAs(eHere, seatB, vault.KnownOriginAcceptedProposal, ver0.Hash())
	otherPrevious := knownAs(eHere, seatC, vault.KnownOriginAcceptedProposal, hashOf("another previous version"))
	chainOnly := knownAs(eHere, seatC, vault.KnownOriginChain, "")

	rekeyedE := who.member(newcomerE)
	rekeyedE.EncryptionKeyFingerprint = fingerprintOf(signer(newcomerE), "another encryption key")

	acceptedE := valid(t, ver0, seats{seatC: who.member(newcomerE)})

	// After V1 replaced B with D, E presents B's encryption key.
	ver1B := valid(t, ver0, seats{seatB: who.member(newcomerD)})
	twinOfB := who.member(newcomerE)
	twinOfB.EncryptionKeyFingerprint = who.member(holderB).EncryptionKeyFingerprint
	acceptedTwin := valid(t, ver1B, seats{seatC: twinOfB})

	// A sibling of V1 on V0, accepted, withdrawn once V1 became final.
	acceptedOnV0 := valid(t, ver0, seats{seatC: who.member(newcomerE)})

	requiredA := who.first(t, requiredAAndOneOfTwo(), holderA, holderB, holderC)
	rolesSwapped := next(requiredA, seats{seatOf(t, requiredA, holderC): who.member(newcomerD)})
	rolesSwapped.AccessRule = accessrule.Rule{
		Required: []uuid.UUID{signer(holderB)}, Optional: []uuid.UUID{signer(holderA), signer(newcomerD)}, Threshold: 1,
	}
	require.NoError(t, rolesSwapped.Validate())

	ruleChanged := replaceC
	ruleChanged.AccessRule.Threshold = 3
	require.NoError(t, ruleChanged.Validate())

	seatsChanged := next(ver0, seats{seatC: who.member(newcomerD)})
	for index := range seatsChanged.Participants {
		if seatsChanged.Participants[index].SignerID == signer(newcomerD) {
			seatsChanged.Participants[index].Seat = artifacts.PartyName(signer(newcomerD))
		}
	}
	require.NoError(t, seatsChanged.Validate())

	depthTwo := replaceC
	depthTwo.Sequence = 2

	deeperUnknown := replaceC
	deeperUnknown.Sequence = 3
	deeperUnknown.PreviousVaultHash = hashOf("a version the node never saw")

	siblingOfV1 := valid(t, ver0, seats{seatB: who.member(newcomerE)})
	siblingOfV1.PreviousVaultHash = hashOf("a sibling of the current version")

	forkBelow := valid(t, ver0, seats{seatB: who.member(newcomerE)})

	huge := replaceC
	huge.Sequence = 1 << 62

	nowMs := considerNow()
	tooFar := time.Duration(artifacts.RevisionMaxFutureSkewMs) * time.Millisecond
	longest := time.Duration(artifacts.RevisionMaxWindowMs) * time.Millisecond
	deadline := time.UnixMilli(replaceC.ExpiresAtUnixMs)

	twoOfFour := who.first(t, threshold(2, holderA, holderB, holderC, fourthHolder),
		holderA, holderB, holderC, fourthHolder)
	twoOfFive := who.first(t, threshold(2, holderA, holderB, holderC, fourthHolder, fifthHolder),
		holderA, holderB, holderC, fourthHolder, fifthHolder)
	threeOfFive := who.first(t, threshold(3, holderA, holderB, holderC, fourthHolder, fifthHolder),
		holderA, holderB, holderC, fourthHolder, fifthHolder)
	twoSeats := func(previous artifacts.VaultManifest) artifacts.VaultManifest {
		return valid(t, previous, seats{
			seatOf(t, previous, holderB): who.member(newcomerD), seatOf(t, previous, holderC): who.member(newcomerE),
		})
	}
	oneSeat := func(previous artifacts.VaultManifest) artifacts.VaultManifest {
		return valid(t, previous, seats{seatOf(t, previous, holderC): who.member(newcomerD)})
	}

	requiredB := who.first(t, accessrule.Rule{
		Required: []uuid.UUID{signer(holderB)}, Optional: []uuid.UUID{signer(holderA), signer(holderC)}, Threshold: 1,
	}, holderA, holderB, holderC)

	rekeyedSelf := self
	rekeyedSelf.EncryptionFingerprint = fingerprintOf(signer(holderA), "another encryption key")

	conflicted := chainMemory(ver0)
	conflicted.Conflicts = []vault.Conflict{{
		OwnVaultHash: hashOf("own"), ConflictingVaultHash: hashOf("conflicting"), RecordedAt: storedAt(),
	}}

	restored := chainMemory(ver0)
	restored.Vault.RestoredFromBackup = true

	replaced := chainMemory(ver0)
	replaced.Vault.Membership = vault.MembershipReplaced

	removalRecorded := chainMemory(ver0)
	removalRecorded.Removals = []vault.RemovalRecord{{
		PreviousVaultHash: ver0.Hash(),
		RemovingVaultHash: hashOf("a version removing this node"),
		RecordedAt:        storedAt(),
	}}

	hashOnly := chainMemory(ver0)
	hashOnly.HashOnly = []vault.HashOnly{{VaultHash: hashOf("a version known by its hash")}}

	elsewhere := laterVersion(hashOf("on another previous version"), 1, hashOf("another previous version"),
		vault.VersionStatusPending)
	liveElsewhere := chainMemory(ver0)
	liveElsewhere.Versions = append(liveElsewhere.Versions, elsewhere)
	liveElsewhere.Invitations = []vault.Invitation{managerAccepted(elsewhere.VaultHash)}

	runConsiderCases(t, []considerCase{
		{"current participant gets a seat", member(base, next(ver0, seats{
			seatB: who.member(newcomerD), seatC: who.member(holderB),
		}), self), vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"former participant returns", member(chainMemory(ver0, ver1), valid(t, ver1, seats{
			seatC: who.member(holderC),
		}), self), vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"first-version participant after three replacements",
			member(chainMemory(ver0, ver1, ver2, ver3), cReturnsAtV4, self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"same for a node that joined later",
			member(joinedMemory(ver0, ver1, ver2, ver3), cReturnsAtV4, who.self(newcomerD)),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"new holder reuses a removed participant's identity fingerprint under a new id",
			member(chainMemory(ver0, ver1), valid(t, ver1, seats{seatB: reusesC}), self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"fingerprint repeats inside the version", member(base, next(ver0, seats{
			seatC: repeatsA,
		}), self), vault.OutcomeRefused, vault.ReasonManifestInvalid},
		{"known only from an accepted proposal, same seat, same keys",
			member(acceptedBy(base, acceptedE, vault.VersionStatusWithdrawn), sibling(acceptedE), self),
			vault.OutcomeConsidered, ""},
		{"same, but also a chain entry matches",
			member(acceptedBy(chainMemory(ver0, ver1B), acceptedTwin, vault.VersionStatusWithdrawn),
				sibling(acceptedTwin), self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"same, but under another encryption key", member(acceptedBy(base, acceptedE, vault.VersionStatusWithdrawn),
			valid(t, ver0, seats{seatC: rekeyedE}), self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"same, other seat", member(acceptedBy(base, acceptedE, vault.VersionStatusWithdrawn),
			valid(t, ver0, seats{seatB: who.member(newcomerE)}), self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"same, but accepted on another previous version",
			member(acceptedBy(chainMemory(ver0, ver1B), acceptedOnV0, vault.VersionStatusWithdrawn),
				valid(t, ver1B, seats{seatC: who.member(newcomerE)}), self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"same new node after an expired proposal nobody accepted",
			member(proposed(base, acceptedE, vault.VersionStatusPending,
				invitationFor(acceptedE.Hash(), vault.InvitationStateExpired)), sibling(acceptedE), self),
			vault.OutcomeConsidered, ""},
		{"roles swapped", member(chainMemory(requiredA), rolesSwapped, self),
			vault.OutcomeRefused, vault.ReasonShapeChanged},
		{"rule changed", member(base, ruleChanged, self), vault.OutcomeRefused, vault.ReasonShapeChanged},
		{"set of seats changed", member(base, seatsChanged, self), vault.OutcomeRefused, vault.ReasonShapeChanged},
		{"depth not one more", member(base, depthTwo, self), vault.OutcomeRefused, vault.ReasonNotNext},
		{"deeper version, unknown predecessor", member(base, deeperUnknown, self),
			vault.OutcomeNeedLineage, vault.ReasonNotNext},
		{"sibling of the current version", member(chainMemory(ver0, ver1), siblingOfV1, self),
			vault.OutcomeRefused, vault.ReasonNotNext},
		{"fork below the current version", member(chainMemory(ver0, ver1), forkBelow, self),
			vault.OutcomeRefused, vault.ReasonForkBelow},
		{"huge sequence", member(base, huge, self), vault.OutcomeRefused, vault.ReasonManifestInvalid},
		{"window longer than 30 days",
			member(base, windowed(replaceC, proposalCreated(), longest+time.Millisecond), self),
			vault.OutcomeRefused, vault.ReasonWindowTooLong},
		{"exactly 30 days", member(base, windowed(replaceC, proposalCreated(), longest), self),
			vault.OutcomeConsidered, ""},
		{"a millisecond under 30 days",
			member(base, windowed(replaceC, proposalCreated(), longest-time.Millisecond), self),
			vault.OutcomeConsidered, ""},
		{"created more than 5 minutes ahead",
			member(base, windowed(replaceC, nowMs.Add(tooFar+time.Millisecond), day), self),
			vault.OutcomeRefused, vault.ReasonCreatedInFuture},
		{"exactly 5 minutes", member(base, windowed(replaceC, nowMs.Add(tooFar), day), self),
			vault.OutcomeConsidered, ""},
		{"a millisecond under 5 minutes ahead",
			member(base, windowed(replaceC, nowMs.Add(tooFar-time.Millisecond), day), self),
			vault.OutcomeConsidered, ""},
		{"first seen after its deadline", at(member(base, replaceC, self), deadline),
			vault.OutcomeExpiredOnly, vault.ReasonDeadlinePassed},
		{"first seen a millisecond after its deadline",
			at(member(base, replaceC, self), deadline.Add(time.Millisecond)),
			vault.OutcomeExpiredOnly, vault.ReasonDeadlinePassed},
		{"first seen a millisecond before its deadline",
			at(member(base, replaceC, self), deadline.Add(-time.Millisecond)),
			vault.OutcomeConsidered, ""},
		{"2-of-4 two seats", member(chainMemory(twoOfFour), twoSeats(twoOfFour), self),
			vault.OutcomeRefused, vault.ReasonQuorumLost},
		{"2-of-4 one seat", member(chainMemory(twoOfFour), oneSeat(twoOfFour), self), vault.OutcomeConsidered, ""},
		{"2-of-5 two", member(chainMemory(twoOfFive), twoSeats(twoOfFive), self),
			vault.OutcomeRefused, vault.ReasonQuorumLost},
		{"2-of-5 one", member(chainMemory(twoOfFive), oneSeat(twoOfFive), self), vault.OutcomeConsidered, ""},
		{"3-of-5 two", member(chainMemory(threeOfFive), twoSeats(threeOfFive), self), vault.OutcomeConsidered, ""},
		{"lost mandatory seat", member(chainMemory(requiredB), valid(t, requiredB, seats{
			seatOf(t, requiredB, holderB): who.member(newcomerD),
		}), self), vault.OutcomeRefused, vault.ReasonQuorumLost},
		{"nothing changes", member(base, next(ver0, nil), self), vault.OutcomeRefused, vault.ReasonNoChange},
		{"own seat lost", member(base, valid(t, ver0, seats{seatA: who.member(newcomerD)}), self),
			vault.OutcomeRefused, vault.ReasonOwnSeatLost},
		// The core refuses a current participant on another seat before the
		// node's own seat is looked at, so a moved seat is a holder that is
		// not fresh.
		{"own seat moved", member(base, next(ver0, seats{
			seatA: who.member(newcomerD), seatC: who.member(holderA),
		}), self), vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"own seat kept under keys that are not the node's", member(base, replaceC, rekeyedSelf),
			vault.OutcomeRefused, vault.ReasonOwnSeatLost},
		{"conflict recorded", member(conflicted, replaceC, self), vault.OutcomeRefused, vault.ReasonConflictRecorded},
		{"marked restored", member(restored, replaceC, self), vault.OutcomeRefused, vault.ReasonRestoredFromBackup},
		{"replaced node", member(replaced, replaceC, self), vault.OutcomeRefused, vault.ReasonMembershipReplaced},
		{"withdrawn version", member(proposed(base, replaceC, vault.VersionStatusWithdrawn), replaceC, self),
			vault.OutcomeRefused, vault.ReasonWithdrawn},
		{"revoked version", member(revokedBy(base, replaceC), replaceC, self),
			vault.OutcomeRefused, vault.ReasonWithdrawn},
		{"second sibling while an acceptance is live",
			member(acceptedBy(base, replaceC, vault.VersionStatusPending), sibling(replaceC), self),
			vault.OutcomeDeferred, vault.ReasonSiblingLive},
		{"the accepted version itself again",
			member(acceptedBy(base, replaceC, vault.VersionStatusPending), replaceC, self),
			vault.OutcomeConsidered, ""},
		{"sibling after the first was withdrawn",
			member(acceptedBy(base, replaceC, vault.VersionStatusWithdrawn), sibling(replaceC), self),
			vault.OutcomeConsidered, ""},
		{"after it was revoked", member(revokedBy(base, replaceC), sibling(replaceC), self),
			vault.OutcomeConsidered, ""},
		{"removal record on the predecessor", member(removalRecorded, replaceC, self),
			vault.OutcomeDeferred, vault.ReasonSiblingLive},
		{"hash-only acceptance in the vault", member(hashOnly, replaceC, self),
			vault.OutcomeDeferred, vault.ReasonSiblingLive},
		{"an acceptance live on another previous version", member(liveElsewhere, replaceC, self),
			vault.OutcomeConsidered, ""},
		{"deeper version on a stored proposal that the node never saw become final",
			member(proposed(base, ver1, vault.VersionStatusPending), onStoredV1, self),
			vault.OutcomeNeedLineage, vault.ReasonNotNext},
		{"deeper version on a version withdrawn for the node",
			member(proposed(base, ver1, vault.VersionStatusWithdrawn), onStoredV1, self),
			vault.OutcomeNeedLineage, vault.ReasonNotNext},
		{"proposal of another vault", member(base, otherVault, self),
			vault.OutcomeRefused, vault.ReasonManifestInvalid},
		{"every match counts: an acceptance on another seat beside one here",
			member(knownBeside(base, exactlyHere, otherSeat), acceptedE, self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"every match counts: an acceptance on another previous version beside one here",
			member(knownBeside(base, exactlyHere, otherPrevious), acceptedE, self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"every match counts: a chain participant known only from the memory beside an acceptance here",
			member(knownBeside(base, exactlyHere, chainOnly), acceptedE, self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"only an acceptance here, given twice", member(knownBeside(base, exactlyHere, exactlyHere), acceptedE, self),
			vault.OutcomeConsidered, ""},
	})
}

// knownBeside is memory that knows the given participants as well.
func knownBeside(memory vault.Memory, known ...vault.KnownParticipant) vault.Memory {
	memory.Known = append(slices.Clone(memory.Known), known...)

	return memory
}

func knownAs(
	participant artifacts.Participant, seat string, origin vault.KnownOrigin, previous string,
) vault.KnownParticipant {
	return vault.KnownParticipant{
		SignerID:              ids.SignerID(participant.SignerID),
		IdentityFingerprint:   participant.IdentityKeyFingerprint,
		EncryptionFingerprint: participant.EncryptionKeyFingerprint,
		Seat:                  seat,
		Origin:                origin,
		SourceVaultHash:       hashOf("a version naming " + participant.SignerID.String()),
		PreviousVaultHash:     previous,
	}
}

// A considered version, and one shown only as expired, names the holders it
// removes and the ones it seats, each ascending by signer id.
func TestConsiderNamesWhatAVersionChanges(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	ver0 := who.first(t, threshold(3, holderA, holderB, holderC, fourthHolder, fifthHolder),
		holderA, holderB, holderC, fourthHolder, fifthHolder)
	seatB, seatC := seatOf(t, ver0, holderB), seatOf(t, ver0, holderC)

	// E takes B's seat and D takes C's, so the removed and the seated holders
	// come in two different seat orders.
	proposal := valid(t, ver0, seats{seatB: who.member(newcomerE), seatC: who.member(newcomerD)})
	input := member(chainMemory(ver0), proposal, who.self(holderA))

	wantRemoved := []artifacts.Participant{who.member(holderB), who.member(holderC)}
	wantNewcomers := []artifacts.Participant{seated(who.member(newcomerD), seatC), seated(who.member(newcomerE), seatB)}

	considered := vault.Consider(input)
	require.Equal(t, vault.Verdict{
		Outcome: vault.OutcomeConsidered, Reason: "", Removed: wantRemoved, Newcomers: wantNewcomers,
	}, considered)

	expired := vault.Consider(at(input, time.UnixMilli(proposal.ExpiresAtUnixMs)))
	require.Equal(t, vault.Verdict{
		Outcome: vault.OutcomeExpiredOnly, Reason: vault.ReasonDeadlinePassed,
		Removed: wantRemoved, Newcomers: wantNewcomers,
	}, expired)
}

// The holders a version removes are the ones whose seats it gives to others,
// as the version before named them: the same list a considered version shows,
// and never a holder the version keeps on its seat.
func TestRemovedByNamesOnlyTheReplacedHolders(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	ver0 := who.first(t, threshold(3, holderA, holderB, holderC, fourthHolder, fifthHolder),
		holderA, holderB, holderC, fourthHolder, fifthHolder)
	seatB, seatC := seatOf(t, ver0, holderB), seatOf(t, ver0, holderC)

	proposal := valid(t, ver0, seats{seatB: who.member(newcomerE), seatC: who.member(newcomerD)})
	require.NoError(t, artifacts.CheckSuccessor(ver0, proposal))

	removed := vault.RemovedBy(ver0, proposal)
	require.Equal(t, []artifacts.Participant{who.member(holderB), who.member(holderC)}, removed)
	require.Equal(t, vault.Consider(member(chainMemory(ver0), proposal, who.self(holderA))).Removed, removed)

	require.Empty(t, vault.RemovedBy(ver0, ver0), "a version keeping every holder removes no one")
}

// A node that is not yet in the vault takes it on the lineage the hub bound
// to the proposal, rebuilt from its own storage and verified again.
func TestConsiderNewcomer(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	self := who.self(newcomerD)

	ver0 := who.first(t, twoOfThree(), holderA, holderB, holderC)
	seatB, seatC := seatOf(t, ver0, holderB), seatOf(t, ver0, holderC)
	lineage := []artifacts.LineageEntry{{Manifest: ver0, Acceptances: nil}}
	joinsOnC := valid(t, ver0, seats{seatC: who.member(newcomerD)})

	otherRoot := ver0
	otherRoot.CreatedAtUnixMs++
	require.NoError(t, otherRoot.Validate())
	otherLineage := []artifacts.LineageEntry{{Manifest: otherRoot, Acceptances: nil}}
	joinsOtherRoot := valid(t, otherRoot, seats{seatOf(t, otherRoot, holderC): who.member(newcomerD)})

	created := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion2, VaultID: signer(considerVault), Sequence: 0, PreviousVaultHash: "",
		Change: artifacts.ChangeCreated,
		Participants: []artifacts.Participant{
			seated(who.member(holderA), artifacts.NewSeat(signer(holderA))),
			seated(who.member(holderB), artifacts.NewSeat(signer(holderB))),
			seated(who.member(holderC), artifacts.NewSeat(signer(holderC))),
		},
		AccessRule:      twoOfThree(),
		CreatedAtUnixMs: ver0.CreatedAtUnixMs, ExpiresAtUnixMs: ver0.ExpiresAtUnixMs,
	}
	require.NoError(t, created.Validate())
	joinsLayoutTwoRoot := valid(t, created, seats{
		artifacts.NewSeat(signer(holderC)): who.member(newcomerD),
	})

	unsigned := []artifacts.LineageEntry{
		{Manifest: ver0, Acceptances: nil},
		{Manifest: valid(t, ver0, seats{seatB: who.member(newcomerE)}), Acceptances: nil},
	}

	twin := who.member(newcomerE)
	twin.IdentityKeyFingerprint = who.member(newcomerD).IdentityKeyFingerprint
	twin.EncryptionKeyFingerprint = who.member(newcomerD).EncryptionKeyFingerprint

	rekeyed := who.member(newcomerD)
	rekeyed.EncryptionKeyFingerprint = fingerprintOf(signer(newcomerD), "another encryption key")

	underAnotherID := who.member(newcomerE)
	underAnotherID.IdentityKeyFingerprint = who.member(newcomerD).IdentityKeyFingerprint

	// Five holders under 3-of-5; V1 replaced the fifth with E, verified.
	five := who.first(t, threshold(3, holderA, holderB, holderC, fourthHolder, fifthHolder),
		holderA, holderB, holderC, fourthHolder, fifthHolder)
	fiveV1 := valid(t, five, seats{seatOf(t, five, fifthHolder): who.member(newcomerE)})
	fiveLineage := []artifacts.LineageEntry{{Manifest: five, Acceptances: nil}, who.entry(t, fiveV1)}
	require.NoError(t, artifacts.VerifyLineage(fiveLineage))
	joinsFive := valid(t, fiveV1, seats{seatOf(t, five, holderC): who.member(newcomerD)})
	fifthReturns := valid(t, fiveV1, seats{
		seatOf(t, five, holderC):      who.member(newcomerD),
		seatOf(t, five, fourthHolder): who.member(fifthHolder),
	})

	fiveRoot := []artifacts.LineageEntry{{Manifest: five, Acceptances: nil}}
	joinsFiveWithE := valid(t, five, seats{
		seatOf(t, five, holderC):      who.member(newcomerD),
		seatOf(t, five, fourthHolder): who.member(newcomerE),
	})

	earlier := sibling(joinsOnC)
	// Its deadline and the node's rejection of it (storedAt) both lie more
	// than the retention before the node's clock.
	forgettable := windowed(joinsOnC, proposalCreated().Add(-3*day), time.Hour)

	ofAnotherVault := joinsOnC
	ofAnotherVault.VaultID = signer(atRiskVault)
	require.NoError(t, ofAnotherVault.Validate())

	joinedAtV1 := valid(t, ver0, seats{seatC: who.member(newcomerD)})
	joinedAtV1.CreatedAtUnixMs -= 1000

	runConsiderCases(t, []considerCase{
		{"newcomer, genuine lineage", newcomer(vault.Memory{}, joinsOnC, lineage, self), vault.OutcomeConsidered, ""},
		{"newcomer, genuine lineage of two versions", newcomer(vault.Memory{}, joinsFive, fiveLineage, self),
			vault.OutcomeConsidered, ""},
		{"newcomer, no lineage", newcomer(vault.Memory{}, joinsOnC, nil, self),
			vault.OutcomeNeedLineage, vault.ReasonLineageMismatch},
		{"newcomer, lineage ends elsewhere", newcomer(vault.Memory{}, joinsOnC, otherLineage, self),
			vault.OutcomeRefused, vault.ReasonLineageMismatch},
		{"a root that names seats, accepted by all", newcomer(vault.Memory{}, joinsLayoutTwoRoot,
			[]artifacts.LineageEntry{who.entry(t, created)}, self),
			vault.OutcomeConsidered, ""},
		{"a root that names seats, without its acceptances", newcomer(vault.Memory{}, joinsLayoutTwoRoot,
			[]artifacts.LineageEntry{{Manifest: created, Acceptances: nil}}, self),
			vault.OutcomeRefused, vault.ReasonLineageMismatch},
		{"newcomer, lineage that does not verify", newcomer(vault.Memory{},
			valid(t, unsigned[1].Manifest, seats{seatC: who.member(newcomerD)}), unsigned, self),
			vault.OutcomeRefused, vault.ReasonLineageMismatch},
		{"newcomer named twice", newcomer(vault.Memory{}, next(ver0, seats{
			seatB: twin, seatC: who.member(newcomerD),
		}), lineage, self), vault.OutcomeRefused, vault.ReasonManifestInvalid},
		{"newcomer under other fingerprints", newcomer(vault.Memory{},
			valid(t, ver0, seats{seatC: rekeyed}), lineage, self),
			vault.OutcomeRefused, vault.ReasonNewcomerMisnamed},
		{"newcomer not named", newcomer(vault.Memory{},
			valid(t, ver0, seats{seatC: who.member(newcomerE)}), lineage, self),
			vault.OutcomeRefused, vault.ReasonNewcomerMisnamed},
		{"newcomer's key under another id", newcomer(vault.Memory{},
			valid(t, ver0, seats{seatC: underAnotherID}), lineage, self),
			vault.OutcomeRefused, vault.ReasonNewcomerMisnamed},
		{"newcomer already seated in the lineage's last version",
			newcomer(vault.Memory{}, valid(t, fiveV1, seats{
				seatOf(t, five, holderC): who.member(newcomerD),
			}), fiveLineage, who.self(holderA)),
			vault.OutcomeRefused, vault.ReasonNewcomerMisnamed},
		{"newcomer proposed a participant of an earlier lineage version",
			newcomer(vault.Memory{}, fifthReturns, fiveLineage, self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"newcomer proposed a participant the vault's memory holds as removed",
			newcomer(vault.Memory{Removed: []vault.RemovedParticipant{{
				SignerID:              ids.SignerID(signer(newcomerE)),
				IdentityFingerprint:   who.member(newcomerE).IdentityKeyFingerprint,
				EncryptionFingerprint: who.member(newcomerE).EncryptionKeyFingerprint,
				RemovedByVaultHash:    hashOf("a version removing E"),
			}}}, joinsFiveWithE, fiveRoot, self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"newcomer with a fresh second newcomer", newcomer(vault.Memory{}, joinsFiveWithE, fiveRoot, self),
			vault.OutcomeConsidered, ""},
		{"newcomer with a live acceptance on another proposal",
			newcomer(acceptedBy(joiningMemory(ver0), earlier, vault.VersionStatusPending), joinsOnC, lineage, self),
			vault.OutcomeDeferred, vault.ReasonSiblingLive},
		{"newcomer with a live acceptance of this proposal",
			newcomer(acceptedBy(joiningMemory(ver0), joinsOnC, vault.VersionStatusPending), joinsOnC, lineage, self),
			vault.OutcomeConsidered, ""},
		{"newcomer whose earlier acceptance was withdrawn",
			newcomer(acceptedBy(joiningMemory(ver0), earlier, vault.VersionStatusWithdrawn), joinsOnC, lineage, self),
			vault.OutcomeConsidered, ""},
		{"newcomer before accepting, a different proposal",
			newcomer(proposed(joiningMemory(ver0), earlier, vault.VersionStatusPending,
				invitationFor(earlier.Hash(), vault.InvitationStatePending)), joinsOnC, lineage, self),
			vault.OutcomeConsidered, ""},
		{"newcomer, other root after a manager decision",
			newcomer(proposed(joiningMemory(ver0), earlier, vault.VersionStatusWithdrawn,
				managerRejected(earlier.Hash())),
				joinsOtherRoot, otherLineage, self),
			vault.OutcomeRefused, vault.ReasonRootMismatch},
		{"newcomer, other root, a node rejection it must still remember",
			newcomer(proposed(joiningMemory(ver0), earlier, vault.VersionStatusWithdrawn,
				nodeRejected(earlier.Hash())),
				joinsOtherRoot, otherLineage, self),
			vault.OutcomeRefused, vault.ReasonRootMismatch},
		{"newcomer, other root, only a node rejection it may forget",
			newcomer(proposed(joiningMemory(ver0), forgettable, vault.VersionStatusWithdrawn,
				nodeRejected(forgettable.Hash())),
				joinsOtherRoot, otherLineage, self),
			vault.OutcomeConsidered, ""},
		{"newcomer, marked restored", newcomer(restoredJoining(ver0), joinsOnC, lineage, self),
			vault.OutcomeRefused, vault.ReasonRestoredFromBackup},
		{"newcomer, withdrawn proposal",
			newcomer(proposed(joiningMemory(ver0), joinsOnC, vault.VersionStatusWithdrawn), joinsOnC, lineage, self),
			vault.OutcomeRefused, vault.ReasonWithdrawn},
		{"newcomer, created more than 5 minutes ahead", newcomer(vault.Memory{},
			windowed(joinsOnC, considerNow().Add(5*time.Minute+time.Millisecond), day), lineage, self),
			vault.OutcomeRefused, vault.ReasonCreatedInFuture},
		{"newcomer, window longer than 30 days", newcomer(vault.Memory{},
			windowed(joinsOnC, proposalCreated(), 30*day+time.Millisecond), lineage, self),
			vault.OutcomeRefused, vault.ReasonWindowTooLong},
		{"newcomer, first seen after its deadline",
			at(newcomer(vault.Memory{}, joinsOnC, lineage, self), time.UnixMilli(joinsOnC.ExpiresAtUnixMs)),
			vault.OutcomeExpiredOnly, vault.ReasonDeadlinePassed},
		{"newcomer, proposal of another vault than the joining row",
			newcomer(joiningMemory(ver0), ofAnotherVault, lineage, self),
			vault.OutcomeRefused, vault.ReasonManifestInvalid},
		{"invited row is no newcomer", newcomer(rowIn(ver0, vault.StateInvited), joinsOnC, lineage, self),
			vault.OutcomeRefused, vault.ReasonNotNext},
		{"rejected row is no newcomer", newcomer(rowIn(ver0, vault.StateRejected), joinsOnC, lineage, self),
			vault.OutcomeRefused, vault.ReasonNotNext},
		{"expired row is no newcomer", newcomer(rowIn(ver0, vault.StateExpired), joinsOnC, lineage, self),
			vault.OutcomeRefused, vault.ReasonNotNext},
		// The node joined at V1, so a proposal on V0 forks below it, whatever
		// lineage comes along; on the newcomer path it would be considered.
		{"joined row is never judged on a lineage", newcomer(joinedMemory(ver0, joinedAtV1), joinsOnC, lineage, self),
			vault.OutcomeRefused, vault.ReasonForkBelow},
	})
}

// rowIn is a vault whose first version is root, in state.
func rowIn(root artifacts.VaultManifest, state vault.State) vault.Memory {
	memory := joiningMemory(root)
	memory.Vault.State = state

	return memory
}

// Where one input fails two rules, the earlier rule decides: a later one
// could turn a refusal into an outcome the caller treats more softly.
func TestConsiderEvaluatesTheRulesInOrder(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	self := who.self(holderA)

	ver0 := who.first(t, twoOfThree(), holderA, holderB, holderC)
	seatA, seatB, seatC := seatOf(t, ver0, holderA), seatOf(t, ver0, holderB), seatOf(t, ver0, holderC)
	ver1 := valid(t, ver0, seats{seatC: who.member(newcomerD)})
	replaceC := valid(t, ver0, seats{seatC: who.member(newcomerD)})
	future := windowed(replaceC, considerNow().Add(5*time.Minute+time.Millisecond), day)

	everything := func(memory vault.Memory) vault.Memory {
		memory.Vault.Membership = vault.MembershipReplaced
		memory.Vault.RestoredFromBackup = true
		memory.Conflicts = []vault.Conflict{{OwnVaultHash: hashOf("own"), ConflictingVaultHash: hashOf("other")}}

		return memory
	}

	invalid := replaceC
	invalid.Sequence = math.MaxUint64

	withdrawnAndReplaced := proposed(chainMemory(ver0), replaceC, vault.VersionStatusWithdrawn)
	withdrawnAndReplaced.Vault.Membership = vault.MembershipReplaced

	withdrawnAndRestored := proposed(chainMemory(ver0), replaceC, vault.VersionStatusWithdrawn)
	withdrawnAndRestored.Vault.RestoredFromBackup = true

	restoredAndConflicted := chainMemory(ver0)
	restoredAndConflicted.Vault.RestoredFromBackup = true
	restoredAndConflicted.Conflicts = []vault.Conflict{{OwnVaultHash: hashOf("own")}}

	conflictedOnV1 := chainMemory(ver0, ver1)
	conflictedOnV1.Conflicts = []vault.Conflict{{OwnVaultHash: hashOf("own")}}

	forkWithoutChange := next(ver0, nil)

	unknownAndShapeChanged := replaceC
	unknownAndShapeChanged.Sequence = 3
	unknownAndShapeChanged.PreviousVaultHash = hashOf("a version the node never saw")
	unknownAndShapeChanged.AccessRule.Threshold = 3

	cReturnsTooLong := windowed(valid(t, ver1, seats{seatB: who.member(holderC)}),
		proposalCreated(), 30*day+time.Millisecond)
	cTakesOwnSeat := valid(t, ver1, seats{seatA: who.member(holderC)})
	ownSeatLostInFuture := windowed(valid(t, ver0, seats{seatA: who.member(newcomerD)}),
		considerNow().Add(5*time.Minute+time.Millisecond), day)

	live := acceptedBy(chainMemory(ver0), sibling(replaceC), vault.VersionStatusPending)

	runConsiderCases(t, []considerCase{
		{"invalid manifest over every other rule", member(everything(chainMemory(ver0)), invalid, self),
			vault.OutcomeRefused, vault.ReasonManifestInvalid},
		{"invalid manifest over a missing lineage", newcomer(vault.Memory{}, artifacts.VaultManifest{}, nil, self),
			vault.OutcomeRefused, vault.ReasonManifestInvalid},
		{"first version over every other rule", member(everything(chainMemory(ver0)), ver0, self),
			vault.OutcomeRefused, vault.ReasonFirstVersion},
		{"replaced membership over withdrawn", member(withdrawnAndReplaced, replaceC, self),
			vault.OutcomeRefused, vault.ReasonMembershipReplaced},
		{"withdrawn over restored", member(withdrawnAndRestored, replaceC, self),
			vault.OutcomeRefused, vault.ReasonWithdrawn},
		{"restored over conflict", member(restoredAndConflicted, replaceC, self),
			vault.OutcomeRefused, vault.ReasonRestoredFromBackup},
		{"conflict over fork below", member(conflictedOnV1, replaceC, self),
			vault.OutcomeRefused, vault.ReasonConflictRecorded},
		{"fork below over successor failure", member(chainMemory(ver0, ver1), forkWithoutChange, self),
			vault.OutcomeRefused, vault.ReasonForkBelow},
		{"unknown predecessor over successor failure", member(chainMemory(ver0), unknownAndShapeChanged, self),
			vault.OutcomeNeedLineage, vault.ReasonNotNext},
		{"successor failure over not-fresh holder", member(chainMemory(ver0, ver1), cReturnsTooLong, self),
			vault.OutcomeRefused, vault.ReasonWindowTooLong},
		{"not-fresh holder over own seat lost", member(chainMemory(ver0, ver1), cTakesOwnSeat, self),
			vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"own seat lost over future-dated", member(chainMemory(ver0), ownSeatLostInFuture, self),
			vault.OutcomeRefused, vault.ReasonOwnSeatLost},
		{"future-dated over live sibling", member(live, future, self),
			vault.OutcomeRefused, vault.ReasonCreatedInFuture},
		{"live sibling over past deadline", at(member(live, replaceC, self), time.UnixMilli(replaceC.ExpiresAtUnixMs)),
			vault.OutcomeDeferred, vault.ReasonSiblingLive},
	})

	newcomerSelf := who.self(newcomerD)
	lineage := []artifacts.LineageEntry{{Manifest: ver0, Acceptances: nil}}
	otherRoot := ver0
	otherRoot.CreatedAtUnixMs++
	otherLineage := []artifacts.LineageEntry{{Manifest: otherRoot, Acceptances: nil}}
	earlier := sibling(replaceC)
	decided := proposed(joiningMemory(ver0), earlier, vault.VersionStatusWithdrawn, managerRejected(earlier.Hash()))

	withdrawnJoining := proposed(joiningMemory(ver0), replaceC, vault.VersionStatusWithdrawn)
	withdrawnJoining.Vault.RestoredFromBackup = true

	notNamed := valid(t, ver0, seats{seatC: who.member(newcomerE)})
	notNamedNotFresh := valid(t, ver1, seats{seatB: who.member(holderC)})
	twoVersionLineage := []artifacts.LineageEntry{{Manifest: ver0, Acceptances: nil}, who.entry(t, ver1)}
	liveJoining := acceptedBy(joiningMemory(ver0), earlier, vault.VersionStatusPending)

	runConsiderCases(t, []considerCase{
		{"newcomer: withdrawn over restored", newcomer(withdrawnJoining, replaceC, lineage, newcomerSelf),
			vault.OutcomeRefused, vault.ReasonWithdrawn},
		{"newcomer: restored over a missing lineage",
			newcomer(restoredJoining(ver0), replaceC, nil, newcomerSelf),
			vault.OutcomeRefused, vault.ReasonRestoredFromBackup},
		{"newcomer: lineage mismatch over root mismatch", newcomer(decided, replaceC, otherLineage, newcomerSelf),
			vault.OutcomeRefused, vault.ReasonLineageMismatch},
		{"newcomer: root mismatch over successor failure", newcomer(decided, next(otherRoot, nil), otherLineage,
			newcomerSelf), vault.OutcomeRefused, vault.ReasonRootMismatch},
		{"newcomer: not-fresh holder over misnamed", newcomer(vault.Memory{}, notNamedNotFresh, twoVersionLineage,
			newcomerSelf), vault.OutcomeRefused, vault.ReasonHolderNotFresh},
		{"newcomer: misnamed over future-dated", newcomer(vault.Memory{},
			windowed(notNamed, considerNow().Add(5*time.Minute+time.Millisecond), day), lineage, newcomerSelf),
			vault.OutcomeRefused, vault.ReasonNewcomerMisnamed},
		{"newcomer: misnamed over past deadline", at(newcomer(vault.Memory{}, notNamed, lineage, newcomerSelf),
			time.UnixMilli(notNamed.ExpiresAtUnixMs)), vault.OutcomeRefused, vault.ReasonNewcomerMisnamed},
		{"newcomer: future-dated over live acceptance", newcomer(liveJoining, future, lineage, newcomerSelf),
			vault.OutcomeRefused, vault.ReasonCreatedInFuture},
		{"newcomer: live acceptance over past deadline", at(newcomer(liveJoining, replaceC, lineage, newcomerSelf),
			time.UnixMilli(replaceC.ExpiresAtUnixMs)), vault.OutcomeDeferred, vault.ReasonSiblingLive},
	})
}

func restoredJoining(root artifacts.VaultManifest) vault.Memory {
	memory := joiningMemory(root)
	memory.Vault.RestoredFromBackup = true

	return memory
}

// Nothing a hub can send makes the evaluator panic, and none of it is shown
// to the managers: a degenerate input is refused or, at most, makes the node
// ask for a lineage.
func TestConsiderNeverPanicsOnDegenerateInput(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	self := who.self(holderA)
	ver0 := who.first(t, twoOfThree(), holderA, holderB, holderC)
	replaceC := valid(t, ver0, seats{seatOf(t, ver0, holderC): who.member(newcomerD)})

	sequence := func(value uint64, previous string) artifacts.VaultManifest {
		manifest := replaceC
		manifest.Sequence = value
		manifest.PreviousVaultHash = previous

		return manifest
	}

	noParticipants := replaceC
	noParticipants.Participants = nil

	overlong := make([]artifacts.LineageEntry, artifacts.MaxLineageLength+1)
	for index := range overlong {
		overlong[index] = artifacts.LineageEntry{Manifest: ver0, Acceptances: nil}
	}

	unknown := hashOf("unknown")

	inputs := []struct {
		name string
		in   vault.ConsiderInput
	}{
		{"zero input", vault.ConsiderInput{}},
		{"zero manifest on a member", member(chainMemory(ver0), artifacts.VaultManifest{}, self)},
		{"no participants", member(chainMemory(ver0), noParticipants, self)},
		{"vault row without a chain", member(vault.Memory{Vault: chainMemory(ver0).Vault}, replaceC, self)},
		{"zero vault row", member(vault.Memory{Vault: &vault.Vault{}}, replaceC, self)},
		{"vault row in an undeclared state", member(func() vault.Memory {
			memory := chainMemory(ver0)
			memory.Vault.State = "unheard-of"

			return memory
		}(), replaceC, self)},
		{"newcomer, nil lineage", newcomer(vault.Memory{}, replaceC, nil, self)},
		{"newcomer, empty lineage", newcomer(vault.Memory{}, replaceC, []artifacts.LineageEntry{}, self)},
		{"newcomer, one zero entry", newcomer(vault.Memory{}, replaceC, []artifacts.LineageEntry{{}}, self)},
		{"newcomer, a zero entry after the root", newcomer(vault.Memory{}, replaceC,
			[]artifacts.LineageEntry{{Manifest: ver0, Acceptances: nil}, {}}, self)},
		{"newcomer, a lineage longer than the limit", newcomer(vault.Memory{}, replaceC, overlong, self)},
		{"newcomer named nowhere", newcomer(vault.Memory{}, replaceC,
			[]artifacts.LineageEntry{{Manifest: ver0, Acceptances: nil}}, who.self(newcomerE))},
		{"newcomer named twice", newcomer(vault.Memory{}, func() artifacts.VaultManifest {
			twice := replaceC
			twice.Participants = slices.Clone(replaceC.Participants)
			twice.Participants[0].IdentityKeyFingerprint = who.member(newcomerD).IdentityKeyFingerprint

			return twice
		}(), []artifacts.LineageEntry{{Manifest: ver0, Acceptances: nil}}, who.self(newcomerD))},
		{"zero self", member(chainMemory(ver0), replaceC, vault.Self{})},
		{"sequence 0", member(chainMemory(ver0), sequence(0, ver0.Hash()), self)},
		{"deepest sequence on the current version",
			member(chainMemory(ver0), sequence(vault.MaxSequence, ver0.Hash()), self)},
		{"deepest sequence on an unknown version",
			member(chainMemory(ver0), sequence(vault.MaxSequence, unknown), self)},
		{"one past the deepest sequence", member(chainMemory(ver0), sequence(vault.MaxSequence+1, unknown), self)},
		{"largest sequence", member(chainMemory(ver0), sequence(math.MaxUint64, unknown), self)},
		{"largest window", member(chainMemory(ver0), func() artifacts.VaultManifest {
			wide := replaceC
			wide.CreatedAtUnixMs = math.MinInt64
			wide.ExpiresAtUnixMs = math.MaxInt64

			return wide
		}(), self)},
		{"zero clock", at(member(chainMemory(ver0), replaceC, self), time.Time{})},
	}

	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var verdict vault.Verdict
			require.NotPanics(t, func() { verdict = vault.Consider(tc.in) })
			require.Contains(t, []vault.Outcome{vault.OutcomeRefused, vault.OutcomeNeedLineage}, verdict.Outcome,
				"reason %q", verdict.Reason)
			require.True(t, verdict.Reason.IsValid(), "every refusal names its reason")
		})
	}
}

// Two participants are one holder only when the signer id and both key
// fingerprints agree; the seat is not compared.
func TestSameHolderComparesSignerAndBothFingerprints(t *testing.T) {
	t.Parallel()

	held := atRiskParticipant(holderA)
	require.True(t, vault.SameHolder(held, held))

	seated := held
	seated.Seat = "seat-1"
	require.True(t, vault.SameHolder(held, seated), "the seat is not part of a holder")

	otherIdentity := held
	otherIdentity.IdentityKeyFingerprint = fingerprintOf(signer(holderB), "identity")
	require.False(t, vault.SameHolder(held, otherIdentity))

	otherEncryption := held
	otherEncryption.EncryptionKeyFingerprint = fingerprintOf(signer(holderB), "encryption")
	require.False(t, vault.SameHolder(held, otherEncryption))

	otherSigner := held
	otherSigner.SignerID = signer(holderB)
	require.False(t, vault.SameHolder(held, otherSigner))
}
