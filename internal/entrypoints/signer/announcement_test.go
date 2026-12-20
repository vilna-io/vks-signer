//nolint:testpackage // reads the unexported build-version mapping of this composition root.
package signer

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/support"
)

// The build version is whatever the build stamped: a release tag, a
// pre-release tag, a bare commit, a dirty tree or nothing at all. Only the
// first two built from a clean tree are releases, and only their
// MAJOR.MINOR.PATCH reaches the wire.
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

// The capability list is the four actions plus one family capability for each
// family this build serves. The Solana stub is in the chain set and serves
// nothing, so it announces nothing.
func TestTheAnnouncedCapabilitiesFollowTheServedFamilies(t *testing.T) {
	t.Parallel()

	capabilities, err := announcedCapabilities(ProvideChainSet())
	require.NoError(t, err)

	require.Equal(t, []support.Capability{
		"account.activate.v1",
		"account.dkg.v1",
		"family.bitcoin.v1",
		"family.evm.v1",
		"family.tron.v1",
		"transaction.sign.v1",
		"vault.accept.v1",
	}, capabilities)
}

func TestTheAnnouncementCarriesTheMappedReleaseAndTheCapabilities(t *testing.T) {
	t.Parallel()

	announcement, err := ProvideAnnouncement("v0.10.0-rc.1", ProvideChainSet())
	require.NoError(t, err)

	capabilities, err := announcedCapabilities(ProvideChainSet())
	require.NoError(t, err)

	require.Equal(t, support.Release{Major: 0, Minor: 10, Patch: 0}, announcement.Release)
	require.Equal(t, capabilities, announcement.Capabilities)
}
