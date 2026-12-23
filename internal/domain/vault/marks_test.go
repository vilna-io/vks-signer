package vault_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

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
		Accounts: []ids.AccountID{
			ids.AccountID(uuid.MustParse("01993c3c-0000-7000-8000-000000000c01")),
			ids.AccountID(uuid.MustParse("01993c3c-0000-7000-8000-000000000c02")),
		},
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
// the participants and accounts in, or a member listed twice, does not change
// it, while every mark and the acceptance do. It has the form of every other
// audit payload.
func TestTheMarksDigestIsStableAndNamesEveryMark(t *testing.T) {
	t.Parallel()

	acceptance := "sha256:" + string(make64('d'))
	marks := marksFixture()
	digest := marks.Digest(acceptance)

	require.Regexp(t, `^sha256:[0-9a-f]{64}$`, digest)

	reordered := marksFixture()
	reordered.Removed = []ids.SignerID{marks.Removed[1], marks.Removed[0], marks.Removed[1]}
	reordered.Accounts = []ids.AccountID{marks.Accounts[1], marks.Accounts[0]}
	require.Equal(t, digest, reordered.Digest(acceptance), "the sets are digested in one order, each member once")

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

	accounts := marksFixture()
	accounts.Accounts = nil
	changed["the accounts"] = accounts

	moved := marksFixture()
	moved.Removed, moved.Accounts = nil, []ids.AccountID{
		ids.AccountID(marks.Removed[0].UUID()), ids.AccountID(marks.Removed[1].UUID()),
		marks.Accounts[0], marks.Accounts[1],
	}
	changed["a participant listed as an account"] = moved

	for name, other := range changed {
		require.NotEqual(t, digest, other.Digest(acceptance), name)
	}

	require.NotEqual(t, digest, marks.Digest("sha256:"+string(make64('e'))), "the acceptance")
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
