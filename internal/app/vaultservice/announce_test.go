package vaultservice_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// newAnnouncements wires the fakes into the Hub-announcement surface. The
// identity may stay nil for the gates that never reach it — a manifest refused
// for its shape or its rule is refused before this signer has to say who it
// is.
func newAnnouncements(
	t *testing.T,
	repo *testRepository,
	manager *testManager,
	identity *testIdentity,
	auditor *testAuditor,
	clock *testClock,
) *vaultservice.Announcements {
	t.Helper()

	now := testNow
	if clock != nil {
		now = clock.Now
	}

	return vaultservice.NewAnnouncements(manager, repo, auditor, identity, now)
}

// manifestOver re-bases the fixture onto its own roster and rule: the gates
// under test each need one specific shape, and every other field stays a
// manifest the core would accept.
func manifestOver(
	participants []artifacts.Participant,
	rule accessrule.Rule,
) artifacts.VaultManifest {
	manifest := testManifest()
	manifest.Participants = slices.Clone(participants)
	manifest.AccessRule = rule

	for index, participant := range manifest.Participants {
		if participant.Seat == "" {
			manifest.Participants[index].Seat = artifacts.NewSeat(participant.SignerID)
		}
	}

	return manifest
}

func TestAnnounceStoresANewVaultAndItsReceptionAuditEvent(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, nil)

	result, err := announcements.Announce(t.Context(), testManifest())
	require.NoError(t, err)

	require.Equal(t, vault.StateInvited, result.State)
	require.Equal(t, testManifest().Hash(), result.VaultHash)
	require.Equal(t, testManifest().VaultID, result.VaultID.UUID())
	require.Equal(t, testNow(), result.ReceivedAt, "reception is timed by this signer's clock")
	require.Nil(t, result.Acceptance)
	require.Equal(t, 1, repo.insertCalls)
	require.Len(t, auditor.appends, 1, "a new vault did not record its reception")
	require.Equal(t, audit.EventTypeVaultInvited, auditor.appends[0].eventType)
	require.Equal(t, result.VaultHash, auditor.appends[0].payloadHash,
		"the reception event names the vault by its hash")
	require.Equal(t, testNow(), auditor.appends[0].occurredAt)
}

// An exact re-announce converges on the stored row: same id, same reception
// time, no second insert, no second audit link. A Hub reconciliation pass
// re-announces every due vault, and the evidence chain must grow with what
// happened, not with the Hub's tick.
func TestAnnounceReAnnouncingTheSameManifestConvergesOnTheStoredRow(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, nil)

	first, err := announcements.Announce(t.Context(), testManifest())
	require.NoError(t, err)

	second, err := announcements.Announce(t.Context(), testManifest())
	require.NoError(t, err)

	require.Equal(t, first.VaultID, second.VaultID)
	require.Equal(t, first.ReceivedAt, second.ReceivedAt)
	require.Equal(t, 1, repo.insertCalls, "an exact duplicate must reuse the stored row")
	require.Len(t, auditor.appends, 1, "a re-announced vault grew the audit chain")
}

// Convergence comes BEFORE the gates: a vault this signer already holds is
// this signer's vault whatever has happened to its window since, and the
// resend path reads the row rather than a refusal.
func TestAnnounceReAnnouncingAfterTheWindowClosedStillConverges(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, clock)

	first, err := announcements.Announce(t.Context(), testManifest())
	require.NoError(t, err)

	clock.advance(2 * time.Hour)

	second, err := announcements.Announce(t.Context(), testManifest())
	require.NoError(t, err)
	require.Equal(t, first.VaultID, second.VaultID)
	require.Equal(t, 1, repo.insertCalls)
	require.Len(t, auditor.appends, 1)
}

// A manifest whose window has already closed is refused before anything is
// stored (the structural check in vks-core is not a clock reading, so this
// signer makes its own).
func TestAnnounceRefusesAManifestWhoseWindowClosed(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*artifacts.VaultManifest){
		"the window has passed": func(m *artifacts.VaultManifest) {
			m.ExpiresAtUnixMs = testNow().Add(-time.Second).UnixMilli()
		},
		"the window closes exactly now": func(m *artifacts.VaultManifest) {
			m.ExpiresAtUnixMs = testNow().UnixMilli()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager}
			auditor := &testAuditor{manager: manager}
			// The identity is wired even though the roster gate passes: the
			// gates run shape, rule, roster, window — so a closed window is
			// answered only after this signer has said who it is.
			announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, nil)

			manifest := testManifest()
			mutate(&manifest)

			_, err := announcements.Announce(t.Context(), manifest)
			require.ErrorIs(t, err, errorz.VaultExpired)

			require.Zero(t, repo.insertCalls, "a closed window was stored")
			require.Empty(t, auditor.appends)
		})
	}
}

// Refuse a structurally valid access rule whose smallest authorized quorum
// has fewer than two parties: it cannot produce a supported signature.
func TestAnnounceRefusesARuleThatCannotSign(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := newAnnouncements(t, repo, manager, nil, auditor, nil)

	manifest := testManifest()
	manifest.Participants = manifest.Participants[:2]
	manifest.AccessRule = accessrule.Rule{
		Optional:  []accessrule.SignerID{testSignerID(), testPeerOneID()},
		Threshold: 1,
	}

	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	_, err := announcements.Announce(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.VaultAccessRuleInvalid)

	require.Zero(t, repo.insertCalls)
	require.Empty(t, auditor.appends)
}

// A vault whose roster does not name this signer is somebody else's workflow:
// storing it would plant a row no ceremony here can ever execute.
func TestAnnounceRefusesAVaultThisSignerIsNotIn(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, nil)

	manifest := manifestOver(
		[]artifacts.Participant{
			{SignerID: testPeerOneID(), IdentityKeyFingerprint: testFingerprint(0x12),
				EncryptionKeyFingerprint: testFingerprint(0x22)},
			{SignerID: testPeerTwoID(), IdentityKeyFingerprint: testFingerprint(0x13),
				EncryptionKeyFingerprint: testFingerprint(0x23)},
		},
		accessrule.Rule{Required: []accessrule.SignerID{testPeerOneID(), testPeerTwoID()}},
	)

	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	_, err := announcements.Announce(t.Context(), manifest)
	require.ErrorIs(t, err, errorz.VaultNotParticipant)

	require.Zero(t, repo.insertCalls)
	require.Empty(t, auditor.appends)
}

// The roster naming this signer's ID beside SOMEBODY ELSE'S key fingerprints
// is refused too, and it is the worse of the two shapes.
//
// A hostile hub cannot forge this signer's keys, but it can write a manifest
// that enrols this signer's id under a stranger's fingerprints -- and every
// peer resolves keys from that roster. They would seal envelopes to the
// stranger's encryption key, which this signer cannot open, and verify this
// signer's attestations against the stranger's identity key, which they never
// match (vks-core's certificate check 9). The vault could never produce an
// account, and without this gate it would sit here in INVITED with this
// signer's own decision on it.
//
// The manifest is well formed and this signer IS in the roster: only the
// fingerprints are hostile, one axis per case.
func TestAnnounceRefusesARosterThatEnrolsThisSignerUnderForeignKeys(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*artifacts.Participant){
		"a foreign identity fingerprint": func(p *artifacts.Participant) {
			p.IdentityKeyFingerprint = testFingerprint(0xf1)
		},
		"a foreign encryption fingerprint": func(p *artifacts.Participant) {
			p.EncryptionKeyFingerprint = testFingerprint(0xf2)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager}
			auditor := &testAuditor{manager: manager}
			announcements := newAnnouncements(
				t, repo, manager, newTestIdentity(t, manager), auditor, nil)

			manifest := testManifest()
			participants := slices.Clone(manifest.Participants)

			for index := range participants {
				if participants[index].SignerID == testSignerID() {
					mutate(&participants[index])
				}
			}

			manifest.Participants = participants

			require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

			_, err := announcements.Announce(t.Context(), manifest)
			require.ErrorIs(t, err, errorz.VaultNotParticipant)

			require.Zero(t, repo.insertCalls, "an impersonating roster was stored")
			require.Empty(t, auditor.appends)
		})
	}

	// And the unmodified fixture — this signer's id beside this signer's own
	// fingerprints — still passes, so the gate refuses the hostile value
	// rather than every roster.
	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, nil)

	_, err := announcements.Announce(t.Context(), testManifest())
	require.NoError(t, err, "the roster that names this signer correctly was refused")
	require.Equal(t, 1, repo.insertCalls)
}

// A manifest the core itself refuses is refused here too, and nothing is
// stored — the signer's own gates never see it.
func TestAnnounceRefusesAMalformedManifest(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*artifacts.VaultManifest){
		"the version is unknown": func(m *artifacts.VaultManifest) { m.Version = 99 },
		"the roster is too small": func(m *artifacts.VaultManifest) {
			m.Participants = m.Participants[:1]
			m.AccessRule = accessrule.Rule{Required: m.ParticipantIDs()}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager}
			auditor := &testAuditor{manager: manager}
			announcements := newAnnouncements(t, repo, manager, nil, auditor, nil)

			manifest := testManifest()
			mutate(&manifest)

			require.Error(t, manifest.Validate(), "the fixture must fail the core's own validation")

			_, err := announcements.Announce(t.Context(), manifest)
			require.ErrorIs(t, err, errorz.VaultManifestInvalid)

			require.Zero(t, repo.insertCalls)
			require.Empty(t, auditor.appends)
		})
	}
}

// A stored hash whose bytes disagree with the manifest announcing it is a
// conflict, not a duplicate: the find is by hash, and SameManifest is the
// comparison that decides which of the two it is.
func TestAnnounceRefusesAStoredHashWhoseBytesDisagree(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	stored := invitedVault(t)

	// A second, well-formed manifest that happens to be stored under the first
	// one's hash: the row says one vault, the announcement claims its identity
	// with different bytes.
	other := testManifest()
	other.ExpiresAtUnixMs += 60_000
	stored.VaultHash = other.Hash()

	repo.item = stored
	auditor := &testAuditor{manager: manager}
	announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, nil)

	_, err := announcements.Announce(t.Context(), other)
	require.ErrorIs(t, err, errorz.VaultImmutableMismatch)

	require.Zero(t, repo.insertCalls)
	require.Empty(t, auditor.appends)
}

// layoutTwoManifest re-encodes the fixture in the second manifest layout at
// the given position in its vault's history: seats of its own, a change kind,
// and for a later version the hash of the one before. The result is a value
// the core accepts, so a refusal below is the signer's own.
func layoutTwoManifest(t *testing.T, sequence uint64) artifacts.VaultManifest {
	t.Helper()

	manifest := testManifest()
	manifest.Version = artifacts.VaultManifestVersion2
	manifest.Sequence = sequence
	manifest.Change = artifacts.ChangeCreated

	if sequence > 0 {
		manifest.Change = artifacts.ChangeReplacement
		manifest.PreviousVaultHash = testManifest().Hash()
	}

	participants := slices.Clone(manifest.Participants)
	for index := range participants {
		participants[index].Seat = artifacts.SeatPrefix + uuid.NewString()
	}

	manifest.Participants = participants

	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	return manifest
}

// A first version that names seats is stored as a vault's first version:
// shown with the seats its manifest names, this signer's own among them, and
// decided by the managers like any first version.
func TestAFirstVersionWithSeatsIsStored(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	service := testNew(t, testDeps{
		auditor:      auditor,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     newTestIdentity(t, manager),
		manager:      manager,
		repo:         repo,
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})
	created := layoutTwoManifest(t, 0)

	stored, err := service.announcements.Announce(t.Context(), created)
	require.NoError(t, err)
	require.Equal(t, vault.StateInvited, stored.State)
	require.Equal(t, created.Hash(), stored.VaultHash)
	require.Equal(t, 1, repo.insertCalls)
	require.Len(t, auditor.appends, 1)

	shown, err := service.Find(t.Context(), stored.VaultID)
	require.NoError(t, err)

	ownSeat, ok := created.SeatOf(testSignerID())
	require.True(t, ok)
	require.True(t, strings.HasPrefix(ownSeat, artifacts.SeatPrefix), "the fixture's own seat is not a created seat")
	require.Equal(t, ownSeat, shown.Item.OwnSeat)

	seats := make([]string, 0, len(shown.Item.Participants))
	for _, participant := range shown.Item.Participants {
		seats = append(seats, participant.Seat)
	}

	want := make([]string, 0, len(created.Participants))
	for _, participant := range created.Participants {
		want = append(want, participant.Seat)
	}

	require.ElementsMatch(t, want, seats)

	_, err = service.Decide(t.Context(), vaultservice.DecideDTO{
		VaultID: stored.VaultID.UUID(), Decision: string(vault.DecisionAccepted),
	})
	require.NoError(t, err)
	require.Equal(t, vault.StateAccepted, repo.item.State)
	require.Equal(t, created.Hash(), repo.item.VaultHash)
}

// At the door of a vault's first version, a manifest is taken only as a
// well-formed created version: a replacement, a rule whose lists are out of
// order, a seat derived from a signer id and a manifest of another format,
// with no seats and no change, are each refused as an invalid manifest, and
// nothing is stored.
func TestAFirstVersionThatIsNotACreationIsRefused(t *testing.T) {
	t.Parallel()

	for name, manifest := range map[string]func(t *testing.T) artifacts.VaultManifest{
		"a replacement": func(t *testing.T) artifacts.VaultManifest {
			t.Helper()

			return layoutTwoManifest(t, 1)
		},
		"rule lists out of order": func(t *testing.T) artifacts.VaultManifest {
			t.Helper()

			created := layoutTwoManifest(t, 0)
			created.AccessRule.Required = slices.Clone(created.AccessRule.Required)
			slices.Reverse(created.AccessRule.Required)

			return created
		},
		"a seat derived from a signer id": func(t *testing.T) artifacts.VaultManifest {
			t.Helper()

			created := layoutTwoManifest(t, 0)
			created.Participants = slices.Clone(created.Participants)
			created.Participants[0].Seat = artifacts.PartyName(created.Participants[0].SignerID)

			return created
		},
		"a manifest of another format": func(t *testing.T) artifacts.VaultManifest {
			t.Helper()

			other := layoutTwoManifest(t, 0)
			other.Version = artifacts.VaultManifestVersion2 - 1
			other.Change = ""
			other.Participants = slices.Clone(other.Participants)

			for index := range other.Participants {
				other.Participants[index].Seat = ""
			}

			return other
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			manager := &testManager{}
			repo := &testRepository{manager: manager}
			auditor := &testAuditor{manager: manager}
			announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, nil)

			_, err := announcements.Announce(t.Context(), manifest(t))
			require.ErrorIs(t, err, errorz.VaultManifestInvalid)

			require.Zero(t, repo.insertCalls, "a first version that is not a creation was stored")
			require.Empty(t, auditor.appends)
		})
	}
}

// A later version takes the version path (Versions.Invited, which the signer
// process routes every version of sequence 1 and above to), never the
// first-version path: announced here it is refused, so it is not mistaken for
// a new vault's first version.
func TestALayoutTwoLaterVersionTakesTheVersionPath(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := newAnnouncements(t, repo, manager, newTestIdentity(t, manager), auditor, nil)

	_, err := announcements.Announce(t.Context(), layoutTwoManifest(t, 1))
	require.ErrorIs(t, err, errorz.VaultManifestInvalid)

	require.Zero(t, repo.insertCalls, "a later version was stored as a first version")
	require.Empty(t, auditor.appends, "a later version left an audit event")
}
