//nolint:testpackage // reads the unexported build-version mapping of this composition root.
package signer

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The build version is whatever the build stamped: a release tag, a
// pre-release tag, a commit past a tag as git describe names it, a bare
// commit, a dirty tree or nothing at all. Only the first two built from a
// clean tree are releases, and only their MAJOR.MINOR.PATCH reaches the wire.
func TestTheBuildVersionMapsToTheAnnouncedRelease(t *testing.T) {
	t.Parallel()

	cases := []struct {
		version string
		want    support.Release
	}{
		{version: "v0.9.0", want: support.Release{Major: 0, Minor: 9, Patch: 0}},
		{version: "v0.10.0-rc.1", want: support.Release{Major: 0, Minor: 10, Patch: 0}},
		{version: "v1.2.3-rc.1", want: support.Release{Major: 1, Minor: 2, Patch: 3}},
		{version: "v1.2.3-dirty", want: support.Release{}},
		{version: "v1.2.3-rc.1-dirty", want: support.Release{}},
		// git describe on a commit past a tag: a development build.
		{version: "v1.2.3-4-gabc1234", want: support.Release{}},
		{version: "v1.2.3-17-g0123456789ab", want: support.Release{}},
		{version: "v1.2.3-4-gabc1234-dirty", want: support.Release{}},
		{version: "v1.2.3-rc.1-2-gabc1234", want: support.Release{}},
		{version: "v1.2.3-beta", want: support.Release{Major: 1, Minor: 2, Patch: 3}},
		{version: "v1.2.3-rc-4", want: support.Release{Major: 1, Minor: 2, Patch: 3}},
		{version: "dev", want: support.Release{}},
		{version: "undefined", want: support.Release{}},
		{version: "a1b2c3d", want: support.Release{}},
		{version: "a1b2c3d-dirty", want: support.Release{}},
		{version: "", want: support.Release{}},
		{version: "1.2.3", want: support.Release{}},
		{version: "v1.2", want: support.Release{}},
		{version: "v01.2.3", want: support.Release{}},
		{version: "v1000000.0.0", want: support.Release{}},
	}

	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, announcedRelease(tc.version))
		})
	}
}

// The capability list is the five actions, share backups and share restore,
// plus one family capability for each family this build serves. The Solana
// stub is in the chain set and serves nothing, so it announces nothing.
func TestTheAnnouncedCapabilitiesFollowTheServedFamilies(t *testing.T) {
	t.Parallel()

	capabilities, err := announcedCapabilities(ProvideChainSet())
	require.NoError(t, err)

	require.Equal(t, []support.Capability{
		"account.activate.v1",
		"account.backup.v1",
		"account.dkg.v1",
		"account.restore.v1",
		"family.bitcoin.v1",
		"family.evm.v1",
		"family.tron.v1",
		"transaction.sign.v1",
		"vault.accept.v1",
		"vault.revise.v1",
	}, capabilities)
}

// Every family of the set this process serves announces its capability,
// except the Solana stub, which serves nothing.
func TestEveryFamilyOfTheServedSetAnnouncesExceptTheSolanaStub(t *testing.T) {
	t.Parallel()

	chains := ProvideChainSet()

	capabilities, err := announcedCapabilities(chains)
	require.NoError(t, err)

	for id := range chains {
		announced := slices.Contains(capabilities, support.FamilyV1(id))

		if id == protocol.FamilySolana {
			require.False(t, announced, "the Solana stub announced a capability")

			continue
		}

		require.True(t, announced, "served family %s announced no capability", id)
	}
}

// The announcement is composed from the set it is handed and from no other:
// Run hands it the set the graph serves, so a family left out of that set is
// left out of the announcement too.
func TestTheAnnouncementFollowsTheChainSetItIsGiven(t *testing.T) {
	t.Parallel()

	//nolint:exhaustive // a set serving one family is the point: the others must not be announced.
	announcement, err := ProvideAnnouncement("v0.10.0-rc.1", chain.Set{protocol.FamilyEVM: evm.Family{}})
	require.NoError(t, err)

	require.Equal(t, support.Release{Major: 0, Minor: 10, Patch: 0}, announcement.Release)
	require.Equal(t, []support.Capability{
		"account.activate.v1",
		"account.backup.v1",
		"account.dkg.v1",
		"account.restore.v1",
		"family.evm.v1",
		"transaction.sign.v1",
		"vault.accept.v1",
		"vault.revise.v1",
	}, announcement.Capabilities)
}

// The hello promises later vault versions once, beside the capabilities it
// already announced.
func TestTheHelloAnnouncesVaultRevision(t *testing.T) {
	t.Parallel()

	announcement, err := ProvideAnnouncement("v1.2.3", ProvideChainSet())
	require.NoError(t, err)

	revisions := 0

	for _, capability := range announcement.Capabilities {
		if capability == support.VaultReviseV1 {
			revisions++
		}
	}

	require.Equal(t, 1, revisions, "the hello must announce later vault versions exactly once")

	others := slices.DeleteFunc(slices.Clone(announcement.Capabilities), func(capability support.Capability) bool {
		return capability == support.VaultReviseV1
	})
	require.Equal(t, []support.Capability{
		support.AccountActivateV1,
		support.AccountBackupV1,
		support.AccountDKGV1,
		support.AccountRestoreV1,
		"family.bitcoin.v1",
		"family.evm.v1",
		"family.tron.v1",
		support.TransactionSignV1,
		support.VaultAcceptV1,
	}, others)
}

// The hello announces share backups and share restore, each once and in its
// sorted place: the node takes the backup rounds and the restore frames.
func TestTheAnnouncementCarriesShareBackupsAndRestore(t *testing.T) {
	t.Parallel()

	announcement, err := ProvideAnnouncement("v1.2.3", ProvideChainSet())
	require.NoError(t, err)

	require.True(t, slices.IsSorted(announcement.Capabilities), "the capabilities are not in ascending order")
	require.Equal(t, 1, countOf(announcement.Capabilities, support.AccountBackupV1),
		"the hello must announce share backups exactly once")
	require.Equal(t, 1, countOf(announcement.Capabilities, support.AccountRestoreV1),
		"the hello must announce share restore exactly once")
	require.True(t, announcement.AnnouncesShareBackups())
	require.True(t, announcement.AnnouncesShareRestore())
}

// The backup plane takes part in share backups, and takes restore frames,
// because the build's hello announces them, and only then: an announcement
// without a capability leaves its switch off. This pins the wiring of the
// two switches, read from the announcement the plane is composed with; what
// they turn on is pinned end to end by the session tests of a backup round
// and of a restore (TestABackupRoundRunsThroughASession,
// TestASeatIsRestoredThroughASession).
func TestTheBackupPlaneIsEnabledByTheAnnouncement(t *testing.T) {
	t.Parallel()

	announcement, err := ProvideAnnouncement("v1.2.3", ProvideChainSet())
	require.NoError(t, err)

	params := ProvideBackupPlaneParams(nil, nil, nil, nil, announcement, nil)
	require.True(t, params.Announced, "the build announces share backups and its backup plane stays silent")
	require.True(t, bool(params.Restore), "the build announces share restore and its backup plane drops restores")

	without := func(dropped support.Capability) pairing.Announcement {
		changed := announcement
		changed.Capabilities = slices.DeleteFunc(slices.Clone(announcement.Capabilities),
			func(capability support.Capability) bool { return capability == dropped })

		return changed
	}

	require.False(t, ProvideBackupPlaneParams(nil, nil, nil, nil, without(support.AccountBackupV1), nil).Announced,
		"an announcement without share backups enabled the backup plane")
	require.False(t, bool(ProvideBackupPlaneParams(nil, nil, nil, nil, without(support.AccountRestoreV1), nil).Restore),
		"an announcement without share restore enabled the restore frames")
}

func countOf(capabilities []support.Capability, want support.Capability) int {
	count := 0

	for _, capability := range capabilities {
		if capability == want {
			count++
		}
	}

	return count
}
