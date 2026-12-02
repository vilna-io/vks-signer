package artifact_test

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
)

// Account admission must match the vault already accepted and stored here,
// not a peer-supplied replacement. It requires no second manager decision.
func TestAnAccountManifestOfTheAcceptedVaultIsAdmitted(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	require.NoError(t, artifact.CheckAccountManifest(fixture.account, fixture.vault, fixture.now))
}

// The hostile shapes. A Hub may put any vault hash in an account manifest and
// may send a vault manifest that hashes to it; what it cannot do is make
// either match a manifest this node already holds.
func TestAnAccountManifestMustBelongToTheAcceptedVault(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	cases := map[string]struct {
		manifest func() artifacts.AccountManifest
		accepted func() artifacts.VaultManifest
		want     error
	}{
		"it names a vault this signer never accepted": {
			manifest: func() artifacts.AccountManifest {
				manifest := fixture.account
				manifest.VaultHash = otherHash

				return manifest
			},
			accepted: func() artifacts.VaultManifest { return fixture.vault },
			want:     artifact.ErrManifestMismatch,
		},
		"the accepted vault is a different vault": {
			manifest: func() artifacts.AccountManifest { return fixture.account },
			accepted: func() artifacts.VaultManifest { return newCertFixture(t).vault },
			want:     artifact.ErrManifestMismatch,
		},
		"the accepted vault differs by one field": {
			manifest: func() artifacts.AccountManifest { return fixture.account },
			accepted: func() artifacts.VaultManifest {
				moved := fixture.vault
				moved.ExpiresAtUnixMs += 1000

				return moved
			},
			want: artifact.ErrManifestMismatch,
		},
		"the manifest is not a valid manifest at all": {
			manifest: func() artifacts.AccountManifest {
				manifest := fixture.account
				// A format whose family this vocabulary declares and whose
				// suite the manifest then contradicts: valid-looking, and
				// refused by the manifest's own Validate.
				manifest.AddressFormat = protocol.AddressFormatSolana

				return manifest
			},
			accepted: func() artifacts.VaultManifest { return fixture.vault },
			want:     artifact.ErrManifestMismatch,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := artifact.CheckAccountManifest(tc.manifest(), tc.accepted(), fixture.now)
			require.Error(t, err)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// vks-core checks a window structurally and reads no clock at all, by design,
// so whether one has actually elapsed is the caller's job everywhere. This is
// where the signer discharges it for an account manifest -- and the boundary
// is exclusive, matching the structural rule: a manifest whose window ends at
// this instant has no time left in it.
func TestAnAccountManifestPastItsWindowIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	expiry := time.UnixMilli(fixture.account.ExpiresAtUnixMs).UTC()

	require.NoError(t, artifact.CheckAccountManifest(
		fixture.account, fixture.vault, expiry.Add(-time.Millisecond)))

	require.ErrorIs(t,
		artifact.CheckAccountManifest(fixture.account, fixture.vault, expiry),
		artifact.ErrManifestExpired)

	require.ErrorIs(t,
		artifact.CheckAccountManifest(fixture.account, fixture.vault, expiry.Add(time.Hour)),
		artifact.ErrManifestExpired)
}

// The key epoch is an untrusted uint64 on the wire and a signed int64 in every
// column that stores it, and vks-core bounds neither: Validate reads the
// version, the id, the vault hash, the format/suite pair, the protocol block
// and the window, and nothing else. A manifest naming an epoch past MaxInt64
// is refused HERE, at the ingress, so the cast further down cannot wrap it
// into a negative epoch -- which would arrive as a CHECK constraint the Hub
// redelivers forever instead of the terminal answer a permanent input defect
// earns.
func TestAnAccountManifestNamingAnUnstorableKeyEpochIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	hostile := fixture.account
	hostile.KeyEpoch = math.MaxInt64 + 1
	require.NoError(t, hostile.Validate(),
		"vks-core does not bound the key epoch; the bound this test names is this signer's own")

	require.ErrorIs(t,
		artifact.CheckAccountManifest(hostile, fixture.vault, fixture.now),
		artifact.ErrManifestMismatch)

	// The boundary itself is storable, so the refusal is a bound rather than
	// an off-by-one that would refuse a legal epoch.
	edge := fixture.account
	edge.KeyEpoch = math.MaxInt64
	require.NoError(t, artifact.CheckAccountManifest(edge, fixture.vault, fixture.now))
}
