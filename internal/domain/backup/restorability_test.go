package backup_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Fixed public test identities in ascending order, so every roster below is
// already in the order a manifest requires. A, B and C hold the first
// version; D and E are newcomers.
const (
	restVault   = "0190a0b1-0000-7000-8000-0000000002a0"
	restHolderA = "0190a0b1-0000-7000-8000-0000000002a1"
	restHolderB = "0190a0b1-0000-7000-8000-0000000002a2"
	restHolderC = "0190a0b1-0000-7000-8000-0000000002a3"
	restHolderD = "0190a0b1-0000-7000-8000-0000000002b1"
	restHolderE = "0190a0b1-0000-7000-8000-0000000002b2"

	restAccountOne = "0190a0b1-0000-7000-8000-0000000002c1"
	restAccountTwo = "0190a0b1-0000-7000-8000-0000000002c2"

	restRoundOne = "0190a0b1-0000-7000-8000-0000000002d1"
	restRoundTwo = "0190a0b1-0000-7000-8000-0000000002d2"
)

func restSigner(id string) uuid.UUID { return uuid.MustParse(id) }

func restFingerprint(id, key string) identity.Fingerprint {
	sum := sha256.Sum256([]byte(id + "/" + key))

	return identity.Fingerprint("sha256:" + hex.EncodeToString(sum[:]))
}

func restParticipant(id string) artifacts.Participant {
	return artifacts.Participant{
		SignerID:                 restSigner(id),
		Seat:                     "",
		IdentityKeyFingerprint:   restFingerprint(id, "identity"),
		EncryptionKeyFingerprint: restFingerprint(id, "encryption"),
	}
}

func restAnyOf(threshold int, holders ...string) accessrule.Rule {
	optional := make([]uuid.UUID, 0, len(holders))
	for _, holder := range holders {
		optional = append(optional, restSigner(holder))
	}

	return accessrule.Rule{Required: nil, Optional: optional, Threshold: threshold}
}

// restFirst is a first-layout vault of holders under rule.
func restFirst(t *testing.T, rule accessrule.Rule, holders ...string) artifacts.VaultManifest {
	t.Helper()

	participants := make([]artifacts.Participant, 0, len(holders))
	for _, holder := range holders {
		participants = append(participants, restParticipant(holder))
	}

	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion1,
		VaultID:           restSigner(restVault),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            "",
		Participants:      participants,
		AccessRule:        rule,
		CreatedAtUnixMs:   1,
		ExpiresAtUnixMs:   2,
	}
	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	return manifest
}

// restNext builds the next version of previous: every seat keeps its holder
// unless holders names a different participant for it, and the access rule
// follows each seat to its new holder.
func restNext(
	t *testing.T, previous artifacts.VaultManifest, holders map[string]artifacts.Participant,
) artifacts.VaultManifest {
	t.Helper()

	byOldID := make(map[uuid.UUID]uuid.UUID, len(previous.Participants))
	participants := make([]artifacts.Participant, 0, len(previous.Participants))

	for _, held := range previous.Participants {
		seat, ok := previous.SeatOf(held.SignerID)
		require.True(t, ok)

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
		out := make([]uuid.UUID, 0, len(list))
		for _, id := range list {
			out = append(out, byOldID[id])
		}

		return out
	}

	rule := accessrule.Rule{
		Required:  translate(previous.AccessRule.Required),
		Optional:  translate(previous.AccessRule.Optional),
		Threshold: previous.AccessRule.Threshold,
	}.Canonicalize()
	if len(rule.Required) == 0 {
		rule.Required = nil
	}

	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           previous.VaultID,
		Sequence:          previous.Sequence + 1,
		PreviousVaultHash: previous.Hash(),
		Change:            artifacts.ChangeReplacement,
		Participants:      participants,
		AccessRule:        rule,
		CreatedAtUnixMs:   previous.CreatedAtUnixMs + 10,
		ExpiresAtUnixMs:   previous.CreatedAtUnixMs + 20,
	}
	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	return manifest
}

// restDrop builds the next version of previous without leaving's seat:
// every other seat keeps its holder, under rule.
func restDrop(
	t *testing.T, previous artifacts.VaultManifest, leaving string, rule accessrule.Rule,
) artifacts.VaultManifest {
	t.Helper()

	participants := make([]artifacts.Participant, 0, len(previous.Participants))

	for _, held := range previous.Participants {
		if held.SignerID == restSigner(leaving) {
			continue
		}

		seat, ok := previous.SeatOf(held.SignerID)
		require.True(t, ok)

		held.Seat = seat
		participants = append(participants, held)
	}

	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           previous.VaultID,
		Sequence:          previous.Sequence + 1,
		PreviousVaultHash: previous.Hash(),
		Change:            artifacts.ChangeReplacement,
		Participants:      participants,
		AccessRule:        rule,
		CreatedAtUnixMs:   previous.CreatedAtUnixMs + 10,
		ExpiresAtUnixMs:   previous.CreatedAtUnixMs + 20,
	}
	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	return manifest
}

// restSeat is the seat holder holds in the first version: its layout-1 seat,
// which every later version keeps.
func restSeat(holder string) string { return artifacts.PartyName(restSigner(holder)) }

// restKeys is a recovery key set of version naming issue for every holder,
// unless issues names another one for its signer.
func restKeys(version artifacts.VaultManifest, issues map[string]uint64) []artifacts.RecoveryKeySetEntry {
	entries := make([]artifacts.RecoveryKeySetEntry, 0, len(version.Participants))

	for index, participant := range version.Participants {
		seat, _ := version.SeatOf(participant.SignerID)

		issue, named := issues[participant.SignerID.String()]
		if !named {
			issue = 1
		}

		entries = append(entries, artifacts.RecoveryKeySetEntry{
			Seat: seat, SignerID: participant.SignerID, Issue: issue, PublicKey: []byte{byte(index + 1)},
		})
	}

	slices.SortFunc(entries, func(a, b artifacts.RecoveryKeySetEntry) int { return strings.Compare(a.Seat, b.Seat) })

	return entries
}

func restRound(roundID string, version artifacts.VaultManifest, seats ...string) backup.RestorableRound {
	return backup.RestorableRound{
		RoundID: ids.RoundID(uuid.MustParse(roundID)),
		Version: version,
		Keys:    restKeys(version, nil),
		Seats:   seats,
	}
}

func restAccount(id string, own artifacts.VaultManifest, rounds ...backup.RestorableRound) backup.RestorabilityAccount {
	return backup.RestorabilityAccount{AccountID: ids.AccountID(uuid.MustParse(id)), Own: own, Rounds: rounds}
}

// restHeld is what the node knows each holder still holds: issue 1 for every
// signer named, unless issues lists others.
func restHeld(holders ...string) backup.HeldIssues {
	held := make(backup.HeldIssues, len(holders))
	for _, holder := range holders {
		held[ids.SignerID(restSigner(holder))] = []uint64{1}
	}

	return held
}

func restAccountIDs(values ...string) []ids.AccountID {
	out := make([]ids.AccountID, 0, len(values))
	for _, value := range values {
		out = append(out, ids.AccountID(uuid.MustParse(value)))
	}

	return out
}

// restScenario is a two-of-three vault of A, B and C whose next version
// replaces C with D.
type restScenario struct {
	first    artifacts.VaultManifest
	replaceC artifacts.VaultManifest
}

func newRestScenario(t *testing.T) restScenario {
	t.Helper()

	first := restFirst(t, restAnyOf(2, restHolderA, restHolderB, restHolderC), restHolderA, restHolderB, restHolderC)

	return restScenario{
		first: first,
		replaceC: restNext(t, first, map[string]artifacts.Participant{
			restSeat(restHolderC): restParticipant(restHolderD),
		}),
	}
}

func requireLosing(
	t *testing.T, want []ids.AccountID, accounts []backup.RestorabilityAccount,
	chain []artifacts.VaultManifest, proposed artifacts.VaultManifest, held backup.HeldIssues,
) {
	t.Helper()

	got, err := backup.AccountsLosingRestorability(accounts, chain, proposed, held)
	require.NoError(t, err)
	require.NotNil(t, got, "the answer is an empty list, never nil")
	require.Equal(t, want, got)
}

func TestASeatWithACopyHeldByAQualifyingSetIsRestorable(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	account := restAccount(restAccountOne, vaults.first,
		restRound(restRoundOne, vaults.first, restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)))

	requireLosing(t, []ids.AccountID{}, []backup.RestorabilityAccount{account},
		[]artifacts.VaultManifest{vaults.first}, vaults.replaceC, restHeld(restHolderA, restHolderB))
}

func TestASeatWhoseHoldersChangedSinceTheRoundIsNotRestorable(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)

	// B presents another encryption key in the next version and its own one
	// again in the version after: B is the same holder in the first version
	// and in the proposal, but not in every version between.
	rekeyedB := restParticipant(restHolderB)
	rekeyedB.EncryptionKeyFingerprint = restFingerprint(restHolderB, "another encryption key")
	rekeyed := restNext(t, vaults.first, map[string]artifacts.Participant{restSeat(restHolderB): rekeyedB})
	restored := restNext(t, rekeyed, map[string]artifacts.Participant{
		restSeat(restHolderB): restParticipant(restHolderB),
	})
	proposed := restNext(t, restored, map[string]artifacts.Participant{
		restSeat(restHolderC): restParticipant(restHolderD),
	})
	chain := []artifacts.VaultManifest{vaults.first, rekeyed, restored}
	held := restHeld(restHolderA, restHolderB)
	all := []string{restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)}

	requireLosing(t, restAccountIDs(restAccountOne),
		[]backup.RestorabilityAccount{
			restAccount(restAccountOne, vaults.first, restRound(restRoundOne, vaults.first, all...)),
		},
		chain, proposed, held)

	// A round under the version where B is itself again restores the seat.
	requireLosing(t, []ids.AccountID{},
		[]backup.RestorabilityAccount{restAccount(restAccountOne, vaults.first,
			restRound(restRoundOne, vaults.first, all...), restRound(restRoundTwo, restored, all...))},
		chain, proposed, held)
}

// The leaving seat is required, beside two optional seats of which one is
// enough: no set without the seat itself satisfies the rule.
func TestARequiredSeatInALargerVaultIsNeverRestorable(t *testing.T) {
	t.Parallel()

	rule := accessrule.Rule{
		Required:  []uuid.UUID{restSigner(restHolderC)},
		Optional:  []uuid.UUID{restSigner(restHolderA), restSigner(restHolderB)},
		Threshold: 1,
	}
	first := restFirst(t, rule, restHolderA, restHolderB, restHolderC)
	proposed := restNext(t, first, map[string]artifacts.Participant{
		restSeat(restHolderC): restParticipant(restHolderD),
	})
	account := restAccount(restAccountOne, first,
		restRound(restRoundOne, first, restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)))

	requireLosing(t, restAccountIDs(restAccountOne), []backup.RestorabilityAccount{account},
		[]artifacts.VaultManifest{first}, proposed, restHeld(restHolderA, restHolderB, restHolderC))
}

func TestASeatInAVaultWhereEverySeatIsRequiredIsNeverRestorable(t *testing.T) {
	t.Parallel()

	first := restFirst(t, restAnyOf(2, restHolderA, restHolderB), restHolderA, restHolderB)
	proposed := restNext(t, first, map[string]artifacts.Participant{
		restSeat(restHolderB): restParticipant(restHolderD),
	})
	account := restAccount(restAccountOne, first,
		restRound(restRoundOne, first, restSeat(restHolderA), restSeat(restHolderB)))

	requireLosing(t, restAccountIDs(restAccountOne), []backup.RestorabilityAccount{account},
		[]artifacts.VaultManifest{first}, proposed, restHeld(restHolderA, restHolderB))
}

func TestAnAccountWithoutAConfirmedRoundLosesRestorabilityWhenASeatChanges(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	chain := []artifacts.VaultManifest{vaults.first}
	held := restHeld(restHolderA, restHolderB, restHolderC)

	requireLosing(t, restAccountIDs(restAccountOne),
		[]backup.RestorabilityAccount{restAccount(restAccountOne, vaults.first)}, chain, vaults.replaceC, held)

	// A proposal that changes no seat of the account lists it in no case.
	unchanged := restNext(t, vaults.first, nil)
	requireLosing(t, []ids.AccountID{},
		[]backup.RestorabilityAccount{restAccount(restAccountOne, vaults.first)}, chain, unchanged, held)
}

func TestAHolderWhoseNewestAnnouncementDropsTheIssueDoesNotCount(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	account := restAccount(restAccountOne, vaults.first,
		restRound(restRoundOne, vaults.first, restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)))

	// B's newest announcement holds issue 2 only; the round's key set names
	// issue 1 for B's seat.
	held := restHeld(restHolderA)
	held[ids.SignerID(restSigner(restHolderB))] = []uint64{2}

	requireLosing(t, restAccountIDs(restAccountOne), []backup.RestorabilityAccount{account},
		[]artifacts.VaultManifest{vaults.first}, vaults.replaceC, held)
}

func TestTheSeatsOwnHolderIsLeftOut(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	account := restAccount(restAccountOne, vaults.first,
		restRound(restRoundOne, vaults.first, restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)))

	// C itself and A hold their issues; B holds none. Two holders could open
	// the copy, but one of them is the holder that leaves the seat.
	requireLosing(t, restAccountIDs(restAccountOne), []backup.RestorabilityAccount{account},
		[]artifacts.VaultManifest{vaults.first}, vaults.replaceC, restHeld(restHolderA, restHolderC))
}

// Only the rounds the node confirmed reach the function: what it says
// depends on them alone, and more of them for the same target change
// nothing when one of them already decides.
func TestExtraRoundsForAConfirmedTargetDoNotChangeTheAnswer(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	chain := []artifacts.VaultManifest{vaults.first}
	held := restHeld(restHolderA, restHolderB)
	all := []string{restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)}

	restorable := restRound(restRoundOne, vaults.first, all...)

	// A round whose key set names issues no holder holds any more.
	stale := restRound(restRoundTwo, vaults.first, all...)
	stale.Keys = restKeys(vaults.first, map[string]uint64{restHolderA: 7, restHolderB: 7, restHolderC: 7})

	requireLosing(t, []ids.AccountID{},
		[]backup.RestorabilityAccount{restAccount(restAccountOne, vaults.first, restorable, stale)},
		chain, vaults.replaceC, held)
	requireLosing(t, []ids.AccountID{},
		[]backup.RestorabilityAccount{restAccount(restAccountOne, vaults.first, stale, restorable)},
		chain, vaults.replaceC, held)
	requireLosing(t, restAccountIDs(restAccountOne),
		[]backup.RestorabilityAccount{restAccount(restAccountOne, vaults.first, stale, stale)},
		chain, vaults.replaceC, held)
}

// Where the rule leaves a case open, the account is listed: an account left
// out of the list is the error that loses a share.
func TestAccountsLosingRestorabilityListsWhatItCannotShowRestorable(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	chain := []artifacts.VaultManifest{vaults.first}
	held := restHeld(restHolderA, restHolderB)
	all := []string{restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)}

	withoutC := restRound(restRoundOne, vaults.first, restSeat(restHolderA), restSeat(restHolderB))

	missingEntry := restRound(restRoundOne, vaults.first, all...)
	missingEntry.Keys = slices.DeleteFunc(slices.Clone(missingEntry.Keys),
		func(entry artifacts.RecoveryKeySetEntry) bool { return entry.Seat == restSeat(restHolderB) })

	foreignEntry := restRound(restRoundOne, vaults.first, all...)
	foreignEntry.Keys = slices.Clone(foreignEntry.Keys)

	for index := range foreignEntry.Keys {
		if foreignEntry.Keys[index].Seat == restSeat(restHolderB) {
			foreignEntry.Keys[index].SignerID = restSigner(restHolderE)
		}
	}

	twiceEntry := restRound(restRoundOne, vaults.first, all...)
	for _, entry := range twiceEntry.Keys {
		if entry.Seat == restSeat(restHolderB) {
			twin := entry
			twin.Issue = 9
			twiceEntry.Keys = append(slices.Clone(twiceEntry.Keys), twin)
		}
	}

	// The proposal replaces C and B both: the copy of C would need B, which
	// changes too.
	replaceBC := restNext(t, vaults.first, map[string]artifacts.Participant{
		restSeat(restHolderB): restParticipant(restHolderE),
		restSeat(restHolderC): restParticipant(restHolderD),
	})

	// The node knows B's announcement only under another signer's id.
	heldByOther := restHeld(restHolderA, restHolderE)

	// The next version drops C: nobody holds C's seat any more.
	droppedC := restDrop(t, vaults.first, restHolderC, restAnyOf(1, restHolderA, restHolderB))

	// A round under the version without C's seat that still lists the seat.
	afterDrop := restNext(t, droppedC, nil)
	seatlessRound := restRound(restRoundOne, droppedC, all...)

	cases := []struct {
		name     string
		round    backup.RestorableRound
		chain    []artifacts.VaultManifest
		proposed artifacts.VaultManifest
		held     backup.HeldIssues
	}{
		{
			name:  "a proposal that leaves the seat with no holder",
			round: restRound(restRoundOne, vaults.first, all...), proposed: droppedC, held: restHeld(restHolderA),
		},
		{
			name: "a round whose version does not hold the seat its copies list", round: seatlessRound,
			chain: []artifacts.VaultManifest{vaults.first, droppedC}, proposed: afterDrop, held: held,
		},
		{
			name: "the round holds no copy of the changing seat", round: withoutC,
			proposed: vaults.replaceC, held: held,
		},
		{
			name: "the key set names no key for a holder's seat", round: missingEntry,
			proposed: vaults.replaceC, held: held,
		},
		{
			name: "the key set names another signer on a holder's seat", round: foreignEntry,
			proposed: vaults.replaceC, held: held,
		},
		{name: "the key set names a holder's seat twice", round: twiceEntry, proposed: vaults.replaceC, held: held},
		{
			name: "a holder the proposal changes as well", round: restRound(restRoundOne, vaults.first, all...),
			proposed: replaceBC, held: restHeld(restHolderA, restHolderB, restHolderC),
		},
		{
			name: "no announcement known from a holder", round: restRound(restRoundOne, vaults.first, all...),
			proposed: vaults.replaceC, held: heldByOther,
		},
		{
			name: "no announcement known at all", round: restRound(restRoundOne, vaults.first, all...),
			proposed: vaults.replaceC, held: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			judged := chain
			if tc.chain != nil {
				judged = tc.chain
			}

			requireLosing(t, restAccountIDs(restAccountOne),
				[]backup.RestorabilityAccount{restAccount(restAccountOne, vaults.first, tc.round)},
				judged, tc.proposed, tc.held)
		})
	}
}

func TestAccountsLosingRestorabilityIsSortedAndLeavesItsInputAlone(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	all := []string{restSeat(restHolderB), restSeat(restHolderA), restSeat(restHolderC)}
	round := restRound(restRoundOne, vaults.first, all...)

	accounts := []backup.RestorabilityAccount{
		restAccount(restAccountTwo, vaults.first),
		restAccount(restAccountOne, vaults.first),
		restAccount("0190a0b1-0000-7000-8000-0000000002c3", vaults.first, round),
	}
	chain := []artifacts.VaultManifest{vaults.first}
	held := restHeld(restHolderA, restHolderB)

	before := fmt.Sprintf("%#v %#v %#v %#v", accounts, chain, vaults.replaceC, held)

	requireLosing(t, restAccountIDs(restAccountOne, restAccountTwo), accounts, chain, vaults.replaceC, held)
	require.Equal(t, before, fmt.Sprintf("%#v %#v %#v %#v", accounts, chain, vaults.replaceC, held),
		"the input is not modified")

	requireLosing(t, []ids.AccountID{}, nil, chain, vaults.replaceC, held)
}

func TestAccountsLosingRestorabilityRefusesInputItCannotJudge(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	all := []string{restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)}
	held := restHeld(restHolderA, restHolderB)

	invalid := vaults.first
	invalid.ExpiresAtUnixMs = invalid.CreatedAtUnixMs

	otherVault := vaults.first
	otherVault.VaultID = uuid.MustParse("0190a0b1-0000-7000-8000-0000000002af")
	require.NoError(t, otherVault.Validate())

	invalidProposal := vaults.replaceC
	invalidProposal.ExpiresAtUnixMs = invalidProposal.CreatedAtUnixMs

	// A version after the replacement: it does not follow the first version.
	skipping := restNext(t, vaults.replaceC, nil)

	// A version that is not in the chain, though valid and of the vault.
	unknown := restFirst(t, restAnyOf(2, restHolderA, restHolderB, restHolderC), restHolderA, restHolderB, restHolderC)
	unknown.CreatedAtUnixMs, unknown.ExpiresAtUnixMs = 3, 4
	require.NoError(t, unknown.Validate())

	one := func(own artifacts.VaultManifest, rounds ...backup.RestorableRound) []backup.RestorabilityAccount {
		return []backup.RestorabilityAccount{restAccount(restAccountOne, own, rounds...)}
	}

	cases := []struct {
		name     string
		accounts []backup.RestorabilityAccount
		chain    []artifacts.VaultManifest
		proposed artifacts.VaultManifest
		want     error
	}{
		{
			name: "a proposal that fails validation", accounts: one(vaults.first),
			chain: []artifacts.VaultManifest{vaults.first}, proposed: invalidProposal, want: backup.ErrInvalidProposal,
		},
		{
			name: "a proposal that does not follow the chain's last version", accounts: one(vaults.first),
			chain: []artifacts.VaultManifest{vaults.first}, proposed: skipping, want: backup.ErrInvalidProposal,
		},
		{
			name: "an empty chain", accounts: nil,
			chain: nil, proposed: vaults.replaceC, want: backup.ErrInvalidChain,
		},
		{
			name: "a chain version that fails validation", accounts: nil,
			chain: []artifacts.VaultManifest{invalid}, proposed: vaults.replaceC, want: backup.ErrInvalidChain,
		},
		{
			name: "a chain version of another vault", accounts: nil,
			chain:    []artifacts.VaultManifest{otherVault, vaults.replaceC},
			proposed: skipping, want: backup.ErrInvalidChain,
		},
		{
			name: "a chain whose versions do not follow each other", accounts: nil,
			chain: []artifacts.VaultManifest{vaults.first, skipping}, proposed: restNext(t, skipping, nil),
			want: backup.ErrInvalidChain,
		},
		{
			name: "an account version that fails validation", accounts: one(invalid),
			chain: []artifacts.VaultManifest{vaults.first}, proposed: vaults.replaceC, want: backup.ErrInvalidAccount,
		},
		{
			name: "an account version of another vault", accounts: one(otherVault),
			chain: []artifacts.VaultManifest{vaults.first}, proposed: vaults.replaceC, want: backup.ErrInvalidAccount,
		},
		{
			name: "an account listed twice",
			accounts: []backup.RestorabilityAccount{
				restAccount(restAccountOne, vaults.first), restAccount(restAccountOne, vaults.first),
			},
			chain: []artifacts.VaultManifest{vaults.first}, proposed: vaults.replaceC, want: backup.ErrInvalidAccount,
		},
		{
			name:     "a round whose version is not in the chain",
			accounts: one(vaults.first, restRound(restRoundOne, unknown, all...)),
			chain:    []artifacts.VaultManifest{vaults.first},
			proposed: vaults.replaceC, want: backup.ErrInvalidAccount,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := backup.AccountsLosingRestorability(tc.accounts, tc.chain, tc.proposed, held)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, got)
		})
	}
}

// C leaves its own seat for B's in the next version, and D takes C's seat.
// C, now on another seat, still holds no share that may restore its own.
func TestTheLeavingHolderDoesNotCountFromAnotherSeat(t *testing.T) {
	t.Parallel()

	vaults := newRestScenario(t)
	moved := restNext(t, vaults.first, map[string]artifacts.Participant{
		restSeat(restHolderB): restParticipant(restHolderC),
		restSeat(restHolderC): restParticipant(restHolderD),
	})
	proposed := restNext(t, moved, nil)
	all := []string{restSeat(restHolderA), restSeat(restHolderB), restSeat(restHolderC)}

	requireLosing(t, restAccountIDs(restAccountOne),
		[]backup.RestorabilityAccount{
			restAccount(restAccountOne, vaults.first, restRound(restRoundOne, moved, all...)),
		},
		[]artifacts.VaultManifest{vaults.first, moved}, proposed, restHeld(restHolderA, restHolderC, restHolderD))
}
