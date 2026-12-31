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

// A key epoch above zero names a later key of an existing account, which
// only a transfer of the account to other holders produces, and this signer
// runs no transfer: the manifest is refused whatever the epoch, also past
// MaxInt64, where the epoch could not be stored either. vks-core bounds
// neither (Validate reads the version, the id, the vault hash, the
// format/suite pair, the protocol block and the window), so the refusal is
// this signer's own. Epoch zero is admitted.
func TestAnAccountManifestAboveKeyEpochZeroIsRefused(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)

	for _, epoch := range []uint64{1, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
		hostile := fixture.account
		hostile.KeyEpoch = epoch
		require.NoError(t, hostile.Validate(),
			"vks-core does not bound the key epoch; the refusal this test names is this signer's own")

		err := artifact.CheckAccountManifest(hostile, fixture.vault, fixture.now)
		require.ErrorIs(t, err, artifact.ErrManifestMismatch, "key epoch %d", epoch)
		require.ErrorIs(t, err, artifact.ErrKeyEpochUnsupported, "key epoch %d", epoch)
	}

	require.Zero(t, fixture.account.KeyEpoch)
	require.NoError(t, artifact.CheckAccountManifest(fixture.account, fixture.vault, fixture.now))
}
