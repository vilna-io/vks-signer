package vault_test

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Fixed public test identities in ascending order, so every roster below is
// already in the order a manifest requires. A, B and C hold the first
// version; D and E are newcomers.
const (
	atRiskVault = "01993c3c-0000-7000-8000-0000000000a0"
	holderA     = "01993c3c-0000-7000-8000-0000000000a1"
	holderB     = "01993c3c-0000-7000-8000-0000000000a2"
	holderC     = "01993c3c-0000-7000-8000-0000000000a3"
	newcomerD   = "01993c3c-0000-7000-8000-0000000000b1"
	newcomerE   = "01993c3c-0000-7000-8000-0000000000b2"
)

func signer(id string) uuid.UUID { return uuid.MustParse(id) }

func atRiskParticipant(id string) artifacts.Participant {
	return artifacts.Participant{
		SignerID:                 signer(id),
		Seat:                     "",
		IdentityKeyFingerprint:   fingerprintOf(signer(id), "identity"),
		EncryptionKeyFingerprint: fingerprintOf(signer(id), "encryption"),
	}
}

// firstVersion is a first-layout vault of A, B and C under rule.
func firstVersion(t *testing.T, rule accessrule.Rule) artifacts.VaultManifest {
	t.Helper()

	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion1,
		VaultID:           signer(atRiskVault),
		Sequence:          0,
		PreviousVaultHash: "",
		Change:            "",
		Participants: []artifacts.Participant{
			atRiskParticipant(holderA), atRiskParticipant(holderB), atRiskParticipant(holderC),
		},
		AccessRule:      rule,
		CreatedAtUnixMs: 1,
		ExpiresAtUnixMs: 2,
	}
	require.NoError(t, manifest.Validate(), "the fixture must stay well-formed for the core")

	return manifest
}

func twoOfThree() accessrule.Rule {
	return accessrule.Rule{
		Required:  nil,
		Optional:  []uuid.UUID{signer(holderA), signer(holderB), signer(holderC)},
		Threshold: 2,
	}
}

func requiredAAndOneOfTwo() accessrule.Rule {
	return accessrule.Rule{
		Required:  []uuid.UUID{signer(holderA)},
		Optional:  []uuid.UUID{signer(holderB), signer(holderC)},
		Threshold: 1,
	}
}

// successor builds the next version of previous: every seat keeps its holder
// unless holders names a different participant for it, and the access rule
// follows each seat to its new holder.
func successor(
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

func seatOf(t *testing.T, manifest artifacts.VaultManifest, id string) string {
	t.Helper()

	seat, ok := manifest.SeatOf(signer(id))
	require.True(t, ok)

	return seat
}

func removedBy(manifest artifacts.VaultManifest, id string) vault.RemovedParticipant {
	return vault.RemovedParticipant{
		SignerID:              ids.SignerID(signer(id)),
		IdentityFingerprint:   fingerprintOf(signer(id), "identity"),
		EncryptionFingerprint: fingerprintOf(signer(id), "encryption"),
		RemovedByVaultHash:    manifest.Hash(),
	}
}

func accountOn(id string, version artifacts.VaultManifest) vault.AccountVersion {
	return vault.AccountVersion{AccountID: ids.AccountID(uuid.MustParse(id)), Version: version}
}

const (
	accountOne   = "01993c3c-0000-7000-8000-0000000000c1"
	accountTwo   = "01993c3c-0000-7000-8000-0000000000c2"
	accountThree = "01993c3c-0000-7000-8000-0000000000c3"
)

func accountIDs(values ...string) []ids.AccountID {
	out := make([]ids.AccountID, 0, len(values))
	for _, value := range values {
		out = append(out, ids.AccountID(uuid.MustParse(value)))
	}

	return out
}

func TestAccountsLosingSigning(t *testing.T) {
	t.Parallel()

	first := firstVersion(t, twoOfThree())
	replaceC := successor(t, first, map[string]artifacts.Participant{
		seatOf(t, first, holderC): atRiskParticipant(newcomerD),
	})

	required := firstVersion(t, requiredAAndOneOfTwo())
	replaceRequired := successor(t, required, map[string]artifacts.Participant{
		seatOf(t, required, holderA): atRiskParticipant(newcomerD),
	})

	// V1 replaced C with D and is final; V2 replaces B with E.
	replaceB := successor(t, replaceC, map[string]artifacts.Participant{
		seatOf(t, replaceC, holderB): atRiskParticipant(newcomerE),
	})
	removedByV1 := []vault.RemovedParticipant{removedBy(replaceC, holderC)}

	// B keeps its id and seat but presents another encryption key.
	rekeyedB := atRiskParticipant(holderB)
	rekeyedB.EncryptionKeyFingerprint = fingerprintOf(signer(holderB), "another encryption key")
	rekeyed := successor(t, first, map[string]artifacts.Participant{
		seatOf(t, first, holderB): rekeyedB,
		seatOf(t, first, holderC): atRiskParticipant(newcomerD),
	})

	// B keeps its id and seat but presents another identity key.
	reidentifiedB := atRiskParticipant(holderB)
	reidentifiedB.IdentityKeyFingerprint = fingerprintOf(signer(holderB), "another identity key")
	reidentified := successor(t, first, map[string]artifacts.Participant{
		seatOf(t, first, holderB): reidentifiedB,
		seatOf(t, first, holderC): atRiskParticipant(newcomerD),
	})

	// Every seat keeps its holder and D takes a seat of its own.
	addedSeat := successor(t, first, nil)
	addedD := atRiskParticipant(newcomerD)
	addedD.Seat = artifacts.PartyName(signer(newcomerD))
	addedSeat.Participants = append(slices.Clone(addedSeat.Participants), addedD)
	addedSeat.AccessRule.Optional = append(slices.Clone(addedSeat.AccessRule.Optional), signer(newcomerD))
	require.NoError(t, addedSeat.Validate(), "the fixture must stay well-formed for the core")

	// A and B trade seats; C's seat goes to D. Every original holder is still
	// named, but none on the seat its share is bound to.
	swapped := successor(t, first, map[string]artifacts.Participant{
		seatOf(t, first, holderA): atRiskParticipant(holderB),
		seatOf(t, first, holderB): atRiskParticipant(holderA),
		seatOf(t, first, holderC): atRiskParticipant(newcomerD),
	})

	cases := []struct {
		name     string
		accounts []vault.AccountVersion
		proposed artifacts.VaultManifest
		removed  []vault.RemovedParticipant
		want     []ids.AccountID
	}{
		{
			name:     "replacing one optional seat of two of three keeps a signing set",
			accounts: []vault.AccountVersion{accountOn(accountOne, first)},
			proposed: replaceC,
			removed:  nil,
			want:     []ids.AccountID{},
		},
		{
			name:     "replacing the required seat loses the account",
			accounts: []vault.AccountVersion{accountOn(accountOne, required)},
			proposed: replaceRequired,
			removed:  nil,
			want:     accountIDs(accountOne),
		},
		{
			name: "an account on an older version counts only its own holders",
			accounts: []vault.AccountVersion{
				accountOn(accountOne, first),
				accountOn(accountTwo, replaceC),
			},
			proposed: replaceB,
			removed:  removedByV1,
			want:     accountIDs(accountOne),
		},
		{
			name:     "a removed participant still on its seat does not count",
			accounts: []vault.AccountVersion{accountOn(accountOne, first)},
			proposed: replaceC,
			removed:  []vault.RemovedParticipant{removedBy(replaceC, holderB)},
			want:     accountIDs(accountOne),
		},
		{
			name:     "a holder with the same id and seat and another encryption key does not count",
			accounts: []vault.AccountVersion{accountOn(accountOne, first)},
			proposed: rekeyed,
			removed:  nil,
			want:     accountIDs(accountOne),
		},
		{
			name:     "a holder with the same id and seat and another identity key does not count",
			accounts: []vault.AccountVersion{accountOn(accountOne, first)},
			proposed: reidentified,
			removed:  nil,
			want:     accountIDs(accountOne),
		},
		{
			name:     "a proposal that only adds a seat lists no account",
			accounts: []vault.AccountVersion{accountOn(accountOne, first)},
			proposed: addedSeat,
			removed:  nil,
			want:     []ids.AccountID{},
		},
		{
			name:     "a holder moved to another seat does not count",
			accounts: []vault.AccountVersion{accountOn(accountOne, first)},
			proposed: swapped,
			removed:  nil,
			want:     accountIDs(accountOne),
		},
		{
			name:     "an account on the proposal's own roster keeps every holder",
			accounts: []vault.AccountVersion{accountOn(accountOne, replaceRequired)},
			proposed: replaceRequired,
			removed:  nil,
			want:     []ids.AccountID{},
		},
		{
			name: "the result is sorted by account id whatever the input order",
			accounts: []vault.AccountVersion{
				accountOn(accountThree, first),
				accountOn(accountTwo, replaceC),
				accountOn(accountOne, first),
			},
			proposed: replaceB,
			removed:  removedByV1,
			want:     accountIDs(accountOne, accountThree),
		},
		{
			name:     "no accounts lists none",
			accounts: []vault.AccountVersion{},
			proposed: replaceC,
			removed:  nil,
			want:     []ids.AccountID{},
		},
		{
			name:     "a nil account list lists none",
			accounts: nil,
			proposed: replaceC,
			removed:  nil,
			want:     []ids.AccountID{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := vault.AccountsLosingSigning(tc.accounts, tc.proposed, tc.removed)
			require.NoError(t, err)
			require.NotNil(t, got, "the answer is an empty list, never nil")
			require.Equal(t, tc.want, got)
		})
	}
}

// The account's own seat rule decides. Under the proposal's rule (any two of
// the three holders) the two kept holders would still sign; the account was
// created under a rule that requires the replaced seat's holder.
func TestAccountsLosingSigningJudgesByTheAccountsOwnRule(t *testing.T) {
	t.Parallel()

	required := firstVersion(t, requiredAAndOneOfTwo())
	// The proposal drops the requirement: any two of the three seats.
	loosened := successor(t, required, map[string]artifacts.Participant{
		seatOf(t, required, holderA): atRiskParticipant(newcomerD),
	})
	loosened.AccessRule = accessrule.Rule{
		Required: nil, Optional: []uuid.UUID{signer(holderB), signer(holderC), signer(newcomerD)}, Threshold: 2,
	}
	require.NoError(t, loosened.Validate())

	got, err := vault.AccountsLosingSigning(
		[]vault.AccountVersion{accountOn(accountOne, required)}, loosened, nil)
	require.NoError(t, err)
	require.Equal(t, accountIDs(accountOne), got)

	// The other way round: the account needs any two of three, the proposal
	// would require the newcomer on the replaced seat. The two kept holders
	// still sign the account.
	first := firstVersion(t, twoOfThree())
	tightened := successor(t, first, map[string]artifacts.Participant{
		seatOf(t, first, holderC): atRiskParticipant(newcomerD),
	})
	tightened.AccessRule = accessrule.Rule{
		Required: []uuid.UUID{signer(newcomerD)}, Optional: []uuid.UUID{signer(holderA), signer(holderB)}, Threshold: 1,
	}
	require.NoError(t, tightened.Validate())

	got, err = vault.AccountsLosingSigning([]vault.AccountVersion{accountOn(accountOne, first)}, tightened, nil)
	require.NoError(t, err)
	require.Equal(t, []ids.AccountID{}, got)
}

func TestAccountsLosingSigningRefusesInputItCannotJudge(t *testing.T) {
	t.Parallel()

	first := firstVersion(t, twoOfThree())
	replaceC := successor(t, first, map[string]artifacts.Participant{
		seatOf(t, first, holderC): atRiskParticipant(newcomerD),
	})

	// Two participants share an encryption fingerprint: the version fails
	// validation, and the core's own message would name that fingerprint.
	broken := firstVersion(t, twoOfThree())
	broken.Participants = slices.Clone(broken.Participants)
	broken.Participants[1].EncryptionKeyFingerprint = broken.Participants[0].EncryptionKeyFingerprint
	require.Error(t, broken.Validate())

	otherVault := firstVersion(t, twoOfThree())
	otherVault.VaultID = uuid.MustParse("01993c3c-0000-7000-8000-0000000000af")
	require.NoError(t, otherVault.Validate())

	invalidProposal := replaceC
	invalidProposal.ExpiresAtUnixMs = invalidProposal.CreatedAtUnixMs

	cases := []struct {
		name     string
		accounts []vault.AccountVersion
		proposed artifacts.VaultManifest
		want     error
	}{
		{
			name:     "an account version that fails validation",
			accounts: []vault.AccountVersion{accountOn(accountOne, broken)},
			proposed: replaceC,
			want:     vault.ErrInvalidAccountVersion,
		},
		{
			name:     "an account version of another vault",
			accounts: []vault.AccountVersion{accountOn(accountOne, otherVault)},
			proposed: replaceC,
			want:     vault.ErrInvalidAccountVersion,
		},
		{
			name:     "an account listed twice",
			accounts: []vault.AccountVersion{accountOn(accountOne, first), accountOn(accountOne, first)},
			proposed: replaceC,
			want:     vault.ErrInvalidAccountVersion,
		},
		{
			name:     "a proposal that fails validation",
			accounts: []vault.AccountVersion{accountOn(accountOne, first)},
			proposed: invalidProposal,
			want:     vault.ErrInvalidProposal,
		},
		{
			name:     "a proposal that fails validation with no accounts",
			accounts: nil,
			proposed: invalidProposal,
			want:     vault.ErrInvalidProposal,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := vault.AccountsLosingSigning(tc.accounts, tc.proposed, nil)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, got)

			for _, participant := range broken.Participants {
				for _, fingerprint := range []identity.Fingerprint{
					participant.IdentityKeyFingerprint, participant.EncryptionKeyFingerprint,
				} {
					require.NotContains(t, err.Error(), string(fingerprint), "the error names a key")
				}
			}
		})
	}
}

func atRisk(id string, reason vault.AtRiskReason) vault.AtRisk {
	return vault.AtRisk{AccountID: ids.AccountID(uuid.MustParse(id)), Reason: reason}
}

const (
	vectorOne   = "0190a0b1-0000-7000-8000-000000000001"
	vectorTwo   = "0190a0b1-0000-7000-8000-000000000002"
	vectorThree = "0190a0b1-0000-7000-8000-000000000003"
)

func TestAtRiskHashVectors(t *testing.T) {
	t.Parallel()

	require.Equal(t, "sha256:600e751dd64f1f3fb86ae9bd0d54e3a6a1762af31d15567898830b4adbe60b4b",
		vault.AtRiskHash(nil), "the empty list")
	require.Equal(t, vault.AtRiskHash(nil), vault.AtRiskHash([]vault.AtRisk{}), "an empty and a nil list")

	listed := []vault.AtRisk{
		atRisk(vectorTwo, vault.AtRiskReasonSigning),
		atRisk(vectorOne, vault.AtRiskReasonRestorability),
		atRisk(vectorThree, vault.AtRiskReasonRestorability),
	}
	require.Equal(t, "sha256:6df6547398d9021a48dda6c3cb08e40e16cf25cc23530fbaf1f917fd031cb370",
		vault.AtRiskHash(listed), "signing first, then restorability, ascending within a reason")

	// The same entries in another order are the same list: the hash orders
	// them itself and never hashes the entries by id alone.
	byID := []vault.AtRisk{listed[1], listed[0], listed[2]}
	before := slices.Clone(byID)
	require.Equal(t, vault.AtRiskHash(listed), vault.AtRiskHash(byID))
	idOrdered := sha256.Sum256([]byte("vks-accounts-at-risk-v1\n" +
		vectorOne + " restorability\n" + vectorTwo + " signing\n" + vectorThree + " restorability\n"))
	require.Equal(t, "sha256:c25cf0029112f4b273162a8885896e0b12aea4b93175945bf35ee4a5611b5988",
		"sha256:"+hex.EncodeToString(idOrdered[:]), "the text ordered by id alone")
	require.NotEqual(t, "sha256:c25cf0029112f4b273162a8885896e0b12aea4b93175945bf35ee4a5611b5988",
		vault.AtRiskHash(byID), "the order by id alone")
	require.Equal(t, before, byID, "the input is not modified")
}

func TestAnAccountLosingBothIsListedOnceAsSigning(t *testing.T) {
	t.Parallel()

	got := vault.AccountsAtRisk(accountIDs(vectorTwo), accountIDs(vectorTwo))
	require.Equal(t, []vault.AtRisk{atRisk(vectorTwo, vault.AtRiskReasonSigning)}, got)
}

func TestAccountsAtRisk(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		signing       []ids.AccountID
		restorability []ids.AccountID
		want          []vault.AtRisk
	}{
		{name: "nothing at risk", signing: nil, restorability: nil, want: []vault.AtRisk{}},
		{
			name:          "signing first, then restorability, ascending within a reason",
			signing:       accountIDs(vectorTwo),
			restorability: accountIDs(vectorThree, vectorOne),
			want: []vault.AtRisk{
				atRisk(vectorTwo, vault.AtRiskReasonSigning),
				atRisk(vectorOne, vault.AtRiskReasonRestorability),
				atRisk(vectorThree, vault.AtRiskReasonRestorability),
			},
		},
		{
			name:          "two accounts losing both, given in descending order",
			signing:       accountIDs(vectorThree, vectorOne),
			restorability: accountIDs(vectorThree, vectorTwo, vectorOne),
			want: []vault.AtRisk{
				atRisk(vectorOne, vault.AtRiskReasonSigning),
				atRisk(vectorThree, vault.AtRiskReasonSigning),
				atRisk(vectorTwo, vault.AtRiskReasonRestorability),
			},
		},
		{
			name:          "an account given twice under one reason is listed once",
			signing:       accountIDs(vectorOne, vectorOne),
			restorability: accountIDs(vectorTwo, vectorTwo),
			want: []vault.AtRisk{
				atRisk(vectorOne, vault.AtRiskReasonSigning),
				atRisk(vectorTwo, vault.AtRiskReasonRestorability),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			signing, restorability := slices.Clone(tc.signing), slices.Clone(tc.restorability)

			got := vault.AccountsAtRisk(tc.signing, tc.restorability)
			require.NotNil(t, got, "the list is empty, never nil")
			require.Equal(t, tc.want, got)
			require.Equal(t, signing, tc.signing, "the input is not modified")
			require.Equal(t, restorability, tc.restorability, "the input is not modified")
		})
	}
}

// Every hash AtRiskHash gives has the shape an acceptance must carry; a
// value of another shape -- another prefix, length or case, or no prefix --
// names no list.
func TestTheShapeOfAnAtRiskHash(t *testing.T) {
	t.Parallel()

	empty := vault.AtRiskHash(vault.AccountsAtRisk(nil, nil))
	require.True(t, vault.WellFormedAtRiskHash(empty))
	require.True(t, vault.WellFormedAtRiskHash(vault.AtRiskHash(vault.AccountsAtRisk(
		[]ids.AccountID{ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000002"))}, nil))))

	for _, refused := range []string{
		"", strings.TrimPrefix(empty, "sha256:"), "sha512:" + strings.TrimPrefix(empty, "sha256:"),
		strings.ToUpper(empty[:7]) + empty[7:], "sha256:" + strings.ToUpper(strings.TrimPrefix(empty, "sha256:")),
		empty[:len(empty)-1], empty + "0", "sha256:" + strings.Repeat("g", 64),
	} {
		require.False(t, vault.WellFormedAtRiskHash(refused), "%q", refused)
	}
}
