package vault_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// A lineage the hub sends is placed against the node's chain by hashes
// alone: it repeats the chain, is a prefix of it, extends it, forks from it
// at the first version that differs, or does not start at the node's first
// version at all.
func TestCompareLineage(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	ver0 := who.first(t, twoOfThree(), holderA, holderB, holderC)
	seatB, seatC := seatOf(t, ver0, holderB), seatOf(t, ver0, holderC)
	ver1 := valid(t, ver0, seats{seatC: who.member(newcomerD)})
	ver2 := valid(t, ver1, seats{seatB: who.member(newcomerE)})
	ver3 := valid(t, ver2, seats{seatB: who.member(newcomerF)})
	ver4 := valid(t, ver3, seats{seatB: who.member(newcomerG)})
	fork1 := valid(t, ver0, seats{seatB: who.member(newcomerH)})
	fork2 := valid(t, fork1, seats{seatC: who.member(newcomerD)})

	otherRoot := ver0
	otherRoot.CreatedAtUnixMs++

	chain := chainMemory(ver0, ver1, ver2).Chain
	entries := func(manifests ...artifacts.VaultManifest) []artifacts.LineageEntry {
		out := make([]artifacts.LineageEntry, 0, len(manifests))
		for _, manifest := range manifests {
			out = append(out, artifacts.LineageEntry{Manifest: manifest, Acceptances: nil})
		}

		return out
	}

	cases := []struct {
		name    string
		chain   []vault.Version
		entries []artifacts.LineageEntry
		want    vault.LineageComparison
	}{
		{"equal", chain, entries(ver0, ver1, ver2),
			vault.LineageComparison{Relation: vault.LineageRelationEqual, Extra: nil, ForkFrom: 0}},
		{"prefix", chain, entries(ver0, ver1),
			vault.LineageComparison{Relation: vault.LineageRelationPrefix, Extra: nil, ForkFrom: 0}},
		{"root alone is a prefix", chain, entries(ver0),
			vault.LineageComparison{Relation: vault.LineageRelationPrefix, Extra: nil, ForkFrom: 0}},
		{"extends", chain, entries(ver0, ver1, ver2, ver3, ver4),
			vault.LineageComparison{Relation: vault.LineageRelationExtends, Extra: entries(ver3, ver4), ForkFrom: 0}},
		{"fork at index 1 below a chain of 3", chain, entries(ver0, fork1, fork2),
			vault.LineageComparison{Relation: vault.LineageRelationFork, Extra: nil, ForkFrom: 1}},
		{"fork at the end of the chain", chain, entries(ver0, ver1, valid(t, ver1, seats{
			seatB: who.member(newcomerH),
		})), vault.LineageComparison{Relation: vault.LineageRelationFork, Extra: nil, ForkFrom: 2}},
		{"unanchored: entry 0 differs", chain, entries(otherRoot, ver1, ver2),
			vault.LineageComparison{Relation: vault.LineageRelationUnanchored, Extra: nil, ForkFrom: 0}},
		{"unanchored: empty chain", nil, entries(ver0, ver1),
			vault.LineageComparison{Relation: vault.LineageRelationUnanchored, Extra: nil, ForkFrom: 0}},
		{"unanchored: no entries", chain, nil,
			vault.LineageComparison{Relation: vault.LineageRelationUnanchored, Extra: nil, ForkFrom: 0}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, vault.CompareLineage(tc.chain, tc.entries))
		})
	}
}

// A newcomer's lineage must verify, start at a first version -- a created
// version, accepted by every participant -- and end at the version the
// proposal follows.
func TestCheckNewcomerLineage(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	ver0 := who.first(t, twoOfThree(), holderA, holderB, holderC)
	seatB, seatC := seatOf(t, ver0, holderB), seatOf(t, ver0, holderC)
	ver1 := valid(t, ver0, seats{seatB: who.member(newcomerE)})
	onV0 := valid(t, ver0, seats{seatC: who.member(newcomerD)})
	onV1 := valid(t, ver1, seats{seatC: who.member(newcomerD)})

	root := who.entry(t, ver0)

	cases := []struct {
		name     string
		entries  []artifacts.LineageEntry
		proposed artifacts.VaultManifest
		accepted bool
	}{
		{"the root alone, proposal on it", []artifacts.LineageEntry{root}, onV0, true},
		{"two verified versions, proposal on the last", []artifacts.LineageEntry{root, who.entry(t, ver1)}, onV1, true},
		{"no entries", nil, onV0, false},
		{"proposal on an earlier entry", []artifacts.LineageEntry{root, who.entry(t, ver1)}, onV0, false},
		{"proposal on another version", []artifacts.LineageEntry{root}, onV1, false},
		{"an entry without its acceptances", []artifacts.LineageEntry{
			root, {Manifest: ver1, Acceptances: nil},
		}, onV1, false},
		{"a root without its acceptances", []artifacts.LineageEntry{
			{Manifest: ver0, Acceptances: nil},
		}, onV0, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := vault.CheckNewcomerLineage(tc.entries, tc.proposed)
			if tc.accepted {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, vault.ErrLineageMismatch)
		})
	}

	// A lineage that starts at a later version is refused for its root,
	// whatever else holds of it.
	err := vault.CheckNewcomerLineage([]artifacts.LineageEntry{who.entry(t, ver1)}, onV1)
	require.ErrorIs(t, err, vault.ErrLineageMismatch)
	require.ErrorContains(t, err, "the lineage root")

	// A root of another manifest version is refused by the lineage's own
	// verification, though every participant accepted it.
	for _, version := range []uint64{0, artifacts.VaultManifestVersion + 1} {
		other := ver0
		other.Version = version

		err = vault.CheckNewcomerLineage([]artifacts.LineageEntry{who.entry(t, other)}, onV0)
		require.ErrorIs(t, err, vault.ErrLineageMismatch, "a root of version %d", version)
		require.ErrorContains(t, err, "the lineage fails its continuity check at version 0",
			"a root of version %d", version)
	}
}

// A vault's first version is a created version. A later version is not one.
// The manifest's version is Validate's to judge.
func TestOnlyACreatedVersionIsAFirstVersion(t *testing.T) {
	t.Parallel()

	who := newCast(t)
	created, _ := who.firstWithSeats(t)
	require.True(t, vault.IsFirstVersion(created), "a created version is not taken for a first version")

	later := valid(t, created, seats{})
	require.False(t, vault.IsFirstVersion(later), "a later version is taken for a first version")
}
