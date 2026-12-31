//nolint:testpackage // the role checks newcomerLineage and checkHolder are unexported.
package backuptest

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// A kept holder is no newcomer: without its node stored it is refused with
// a failure that says so, rather than joined to a vault it already holds a
// seat in, and it is refused even when it claims the newcomer's invitation.
func TestAKeptHolderWithoutItsNodeIsRefused(t *testing.T) {
	t.Parallel()

	forEachFirstVersion(t, aKeptHolderWithoutItsNodeIsRefused)
}

func aKeptHolderWithoutItsNodeIsRefused(t *testing.T, firstVersion firstVersionBuilder) {
	t.Helper()

	parties := NewParties(t, 4)
	holders, newcomer := parties[:3], parties[3]
	first := firstVersion(t, holders, AnyTwo(holders))
	entry := Successor(t, first, holders[:2], newcomer, holders[2].ID)

	_, err := newcomerLineage(holders[0], entry)
	require.ErrorIs(t, err, errRole)
	require.ErrorContains(t, err, "store its node first")

	invited, ok := newcomer.lineages.invitation(entry.Manifest.Hash())
	require.True(t, ok)

	holders[0].lineages.invite(entry.Manifest.Hash(), invited)

	_, err = newcomerLineage(holders[0], entry)
	require.ErrorIs(t, err, errRole)
	require.ErrorContains(t, err, "participant of an earlier version")

	_, err = newcomerLineage(holders[2], entry)
	require.ErrorIs(t, err, errRole, "the leaving holder holds no seat in the version")

	lineage, err := newcomerLineage(newcomer, entry)
	require.NoError(t, err)
	require.Len(t, lineage, 1)
}

// A node that gave up its seat takes no later version, as the product's own
// chain refuses it.
func TestAReplacedNodeTakesNoLaterVersion(t *testing.T) {
	t.Parallel()

	forEachFirstVersion(t, aReplacedNodeTakesNoLaterVersion)
}

func aReplacedNodeTakesNoLaterVersion(t *testing.T, firstVersion firstVersionBuilder) {
	t.Helper()

	parties := NewParties(t, 4)
	holders, newcomer := parties[:3], parties[3]
	first := firstVersion(t, holders, AnyTwo(holders))
	entry := Successor(t, first, holders[:2], newcomer, holders[2].ID)

	row := vault.NewJoining(artifacts.LineageEntry{Manifest: first, Acceptances: nil}, now())
	current, _ := vault.VersionZero(row)

	require.NoError(t, checkHolder(holders[0].ID, row, current, entry))

	row.Membership = vault.MembershipReplaced

	err := checkHolder(holders[0].ID, row, current, entry)
	require.ErrorIs(t, err, errRole)
	require.ErrorContains(t, err, "gave up its seat")

	row.Membership = vault.MembershipMember

	require.ErrorIs(t, checkHolder(newcomer.ID, row, current, entry), errRole,
		"a node seated nowhere in its current version moves onto no later one")
}

// firstVersionBuilder makes a vault's first version for the parties under
// the rule.
type firstVersionBuilder func(*testing.T, []Party, accessrule.Rule) artifacts.VaultManifest

// forEachFirstVersion runs check on the first version the product creates
// a vault in, a created version that names seats.
func forEachFirstVersion(t *testing.T, check func(*testing.T, firstVersionBuilder)) {
	t.Helper()

	check(t, FirstVersionV2)
}
