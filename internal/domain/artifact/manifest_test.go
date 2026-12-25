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

// A transfer manifest names a later key epoch of an existing account under
// the node's target version. Epoch zero is a key generation, which this door
// never admits; an epoch past MaxInt64 could not be stored; another version's
// hash and an elapsed window are refused as for any account manifest. The
// shape check makes every one of these checks but the comparison with the
// target.
func TestCheckTransferManifest(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	transfer := fixture.account
	transfer.KeyEpoch = 1

	require.NoError(t, artifact.CheckTransferManifest(transfer, fixture.vault, fixture.now))
	require.NoError(t, artifact.CheckTransferManifestShape(transfer, fixture.now))

	require.ErrorIs(t,
		artifact.CheckTransferManifest(transfer, newCertFixture(t).vault, fixture.now),
		artifact.ErrManifestMismatch, "another target")
	require.NoError(t, artifact.CheckTransferManifestShape(transfer, fixture.now),
		"the shape check does not read the target")

	for name, epoch := range map[string]uint64{
		"epoch zero":       0,
		"past MaxInt64":    math.MaxInt64 + 1,
		"the greatest one": math.MaxUint64,
	} {
		hostile := transfer
		hostile.KeyEpoch = epoch

		require.ErrorIs(t, artifact.CheckTransferManifest(hostile, fixture.vault, fixture.now),
			artifact.ErrManifestMismatch, name)
		require.ErrorIs(t, artifact.CheckTransferManifestShape(hostile, fixture.now),
			artifact.ErrManifestMismatch, name)
	}

	invalid := transfer
	invalid.AddressFormat = protocol.AddressFormatSolana
	require.ErrorIs(t, artifact.CheckTransferManifest(invalid, fixture.vault, fixture.now),
		artifact.ErrManifestMismatch)
	require.ErrorIs(t, artifact.CheckTransferManifestShape(invalid, fixture.now),
		artifact.ErrManifestMismatch)

	expiry := time.UnixMilli(transfer.ExpiresAtUnixMs).UTC()
	require.NoError(t, artifact.CheckTransferManifest(transfer, fixture.vault, expiry.Add(-time.Millisecond)))
	require.ErrorIs(t, artifact.CheckTransferManifest(transfer, fixture.vault, expiry),
		artifact.ErrManifestExpired)
	require.ErrorIs(t, artifact.CheckTransferManifestShape(transfer, expiry),
		artifact.ErrManifestExpired)
}

// A transfer manifest's window, from its creation to its deadline, is at most
// artifact.TransferMaxWindowMs, and it is created at most
// artifact.TransferMaxFutureSkewMs ahead of the node's clock: the try, its
// answers and a restored share live until that deadline. Past either bound
// the manifest is invalid, never expired, and so is a deadline beyond what a
// stored timestamp can hold, whatever its creation.
func TestATransferManifestsWindowIsBounded(t *testing.T) {
	t.Parallel()

	fixture := newCertFixture(t)
	now := fixture.now

	windowed := func(created, expires int64) artifacts.AccountManifest {
		manifest := fixture.account
		manifest.KeyEpoch = 1
		manifest.CreatedAtUnixMs, manifest.ExpiresAtUnixMs = created, expires

		return manifest
	}

	created := now.UnixMilli()
	ahead := created + artifact.TransferMaxFutureSkewMs

	require.Equal(t, artifact.TransferMaxWindowMs, (30 * 24 * time.Hour).Milliseconds(), "30 days")
	require.Equal(t, artifact.TransferMaxFutureSkewMs, (5 * time.Minute).Milliseconds(), "5 minutes")

	for name, manifest := range map[string]artifacts.AccountManifest{
		"a window of exactly the bound":       windowed(created, created+artifact.TransferMaxWindowMs),
		"created exactly the allowance ahead": windowed(ahead, ahead+time.Hour.Milliseconds()),
	} {
		require.NoError(t, artifact.CheckTransferManifest(manifest, fixture.vault, now), name)
		require.NoError(t, artifact.CheckTransferManifestShape(manifest, now), name)
	}

	for name, manifest := range map[string]artifacts.AccountManifest{
		"a window one millisecond longer":       windowed(created, created+artifact.TransferMaxWindowMs+1),
		"created one millisecond further ahead": windowed(ahead+1, ahead+1+time.Hour.Milliseconds()),
		"a deadline no timestamp holds":         windowed(created, math.MaxInt64),
		"a window too long for an int64":        windowed(math.MinInt64+1, math.MaxInt64),
		"both far ahead":                        windowed(math.MaxInt64-time.Hour.Milliseconds(), math.MaxInt64),
	} {
		require.ErrorIs(t, artifact.CheckTransferManifest(manifest, fixture.vault, now),
			artifact.ErrManifestMismatch, name)
		require.ErrorIs(t, artifact.CheckTransferManifestShape(manifest, now),
			artifact.ErrManifestMismatch, name)
		require.NotErrorIs(t, artifact.CheckTransferManifestShape(manifest, now),
			artifact.ErrManifestExpired, name)
	}
}
