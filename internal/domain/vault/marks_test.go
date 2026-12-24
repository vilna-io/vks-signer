package vault_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

func marksFixture() vault.AcceptanceMarks {
	return vault.AcceptanceMarks{
		VersionHash: "sha256:" + string(make64('a')),
		NewHolders:  true,
		Removed: []ids.SignerID{
			ids.SignerID(uuid.MustParse("01993c3c-0000-7000-8000-000000000b01")),
			ids.SignerID(uuid.MustParse("01993c3c-0000-7000-8000-000000000b02")),
		},
		AtRiskHash: "sha256:" + string(make64('c')),
	}
}

func make64(char byte) []byte {
	out := make([]byte, 64)
	for index := range out {
		out[index] = char
	}

	return out
}

// The digest an acceptance's audit event carries names the marks the
// managers gave and the acceptance they gave them for: the order they listed
// the participants in, or a participant listed twice, does not change it,
// while every mark and the acceptance do. It has the form of every other
// audit payload.
func TestTheMarksDigestIsStableAndNamesEveryMark(t *testing.T) {
	t.Parallel()

	acceptance := "sha256:" + string(make64('d'))
	marks := marksFixture()
	digest := marks.Digest(acceptance)

	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, digest)

	reordered := marksFixture()
	reordered.Removed = []ids.SignerID{marks.Removed[1], marks.Removed[0], marks.Removed[1]}
	require.Equal(t, digest, reordered.Digest(acceptance), "the set is digested in one order, each member once")

	changed := map[string]vault.AcceptanceMarks{}

	hash := marksFixture()
	hash.VersionHash = "sha256:" + string(make64('b'))
	changed["the version hash"] = hash

	holders := marksFixture()
	holders.NewHolders = false
	changed["the new holders"] = holders

	removed := marksFixture()
	removed.Removed = removed.Removed[:1]
	changed["the removed participants"] = removed

	atRisk := marksFixture()
	atRisk.AtRiskHash = "sha256:" + string(make64('f'))
	changed["the at-risk hash"] = atRisk

	for name, other := range changed {
		require.NotEqual(t, digest, other.Digest(acceptance), name)
	}

	require.NotEqual(t, digest, marks.Digest("sha256:"+string(make64('e'))), "the acceptance")
}

// The digest covers the at-risk hash under a domain of its own: another hash
// gives another digest, and neither the same encoding nor one that names the
// accounts by an id set gives this digest under the domain
// VKS_SIGNER_ACCEPTANCE_MARKS_V1.
func TestTheMarksDigestCoversTheAtRiskHashUnderItsOwnDomain(t *testing.T) {
	t.Parallel()

	acceptance := "sha256:" + string(make64('d'))
	marks := marksFixture()
	marks.AtRiskHash = vault.AtRiskHash(vault.AccountsAtRisk(nil, nil))

	other := marks
	other.AtRiskHash = vault.AtRiskHash(vault.AccountsAtRisk(
		[]ids.AccountID{ids.AccountID(uuid.MustParse("0190a0b1-0000-7000-8000-000000000002"))}, nil))
	require.NotEqual(t, marks.Digest(acceptance), other.Digest(acceptance), "another at-risk hash")

	encoded := canonical.New().
		String(marks.VersionHash).
		String(acceptance).
		Uint64(1).
		Nested(signerSet(marks.Removed)).
		String(marks.AtRiskHash).
		Finish()

	require.NotEqual(t, canonical.HashString("VKS_SIGNER_ACCEPTANCE_MARKS_V1", encoded), marks.Digest(acceptance),
		"the same encoding under VKS_SIGNER_ACCEPTANCE_MARKS_V1 gives this digest")
	require.NotEqual(t, canonical.HashString("VKS_SIGNER_ACCEPTANCE_MARKS_V1", canonical.New().
		String(marks.VersionHash).
		String(acceptance).
		Uint64(1).
		Nested(signerSet(marks.Removed)).
		Nested(signerSet(nil)).
		Finish()), marks.Digest(acceptance),
		"an id-set encoding under VKS_SIGNER_ACCEPTANCE_MARKS_V1 gives this digest")
}

// signerSet encodes signer ids ascending, each once, as the marks encode a
// set of ids.
func signerSet(members []ids.SignerID) []byte {
	sorted := make([][16]byte, 0, len(members))
	for _, id := range members {
		sorted = append(sorted, [16]byte(id.UUID()))
	}

	slices.SortFunc(sorted, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	sorted = slices.Compact(sorted)

	return canonical.New().Repeated(len(sorted), func(index int, sub *canonical.Encoder) {
		sub.Bytes(sorted[index][:])
	}).Finish()
}

// Two lists name the same members when each member of one is in the other:
// order and repetition aside, nothing more and nothing less.
func TestSameMembersComparesAsSets(t *testing.T) {
	t.Parallel()

	a, b, third := uuid.New(), uuid.New(), uuid.New()

	require.True(t, vault.SameMembers([]uuid.UUID{a, b}, []uuid.UUID{b, a}))
	require.True(t, vault.SameMembers([]uuid.UUID{a, a, b}, []uuid.UUID{b, a}))
	require.True(t, vault.SameMembers([]uuid.UUID{}, nil))
	require.False(t, vault.SameMembers([]uuid.UUID{a}, []uuid.UUID{a, b}), "a member missing")
	require.False(t, vault.SameMembers([]uuid.UUID{a, b, third}, []uuid.UUID{a, b}), "a member too many")
	require.False(t, vault.SameMembers([]uuid.UUID{a, a}, []uuid.UUID{a, b}), "a repeat stands in for no member")
	require.False(t, vault.SameMembers(nil, []uuid.UUID{a}))
}
