package cbmpc_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// restoreCase changes a valid restore into one the backend must refuse with
// want. scalar and blob say whether the library restores a scalar and
// attaches a key blob before the refusal.
type restoreCase struct {
	change       func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf
	want         error
	scalar, blob bool
}

// restoreRefusals are the restores the library itself does not refuse, or
// refuses in a way that names no reason, each with the node's own verdict.
func restoreRefusals(t *testing.T, world *restoreWorld) map[string]restoreCase {
	t.Helper()

	foreign := world.otherAccount(t)
	otherSeat, err := cbmpc.New().OwnPublicShare(t.Context(), world.shares[world.holders[1]].Material)
	require.NoError(t, err)

	otherRules := otherRule(t, world.target)

	return map[string]restoreCase{
		"a part under another leaf name": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.Leaves[0], req.Leaves[1] = req.Leaves[1], req.Leaves[0]

				return parts
			},
			want: mpc.ErrPartsRefused,
		},
		"a corrupted part": {
			change: func(_ *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				parts[0].Bytes()[parts[0].Len()/2] ^= 0xff

				return parts
			},
			want: mpc.ErrPartsRefused,
		},
		"one part only": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.Leaves = req.Leaves[:1]

				return parts[:1]
			},
			want: mpc.ErrPartsRefused,
		},
		// The library compares the own public share it is given with the
		// one inside the public blob, so another account's blob, whose own
		// public share differs, is refused at the attachment.
		"the public blob of another account": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.PublicShare = foreign.PublicShare

				return parts
			},
			want: mpc.ErrPartsRefused, scalar: true,
		},
		// The attached blob's account key is compared with the caller's
		// own: a key the restore does not give back is refused once the
		// share is attached.
		"the key of another account": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.AccountPublicKey = foreign.AccountPublicKey

				return parts
			},
			want: mpc.ErrRestoredShareMismatch, scalar: true, blob: true,
		},
		"the own public share of another seat": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.OwnPublicShare = otherSeat

				return parts
			},
			want: mpc.ErrPartsRefused, scalar: true,
		},
		"versions with different rules": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.TargetVersion = otherRules

				return parts
			},
			want: cbmpc.ErrInvalidAccess,
		},
	}
}

// foreignCopy is what restoring a copy of another account would start
// from: the lost holder's public blob of it and its account key.
type foreignCopy struct {
	PublicShare      []byte
	AccountPublicKey []byte
}

// otherAccount is the lost holder's copy of another account of the same
// vault, with keys of its own.
func (w *restoreWorld) otherAccount(t *testing.T) foreignCopy {
	t.Helper()

	shares := runDKGUnder(t, w.holders, w.copyOf)

	label, err := artifacts.BackupLabel(w.copyOf.VaultID, uuid.Must(uuid.NewV7()), w.seat(t, w.lost),
		w.copyOf.Hash(), w.set.Hash())
	require.NoError(t, err)

	made, err := cbmpc.New().EncryptShare(t.Context(), mpc.EncryptShareRequest{
		Leaves: mpc.BackupLeaves{Version: w.copyOf, KeySet: w.set},
		Label:  label,
	}, shares[w.lost].Material)
	require.NoError(t, err)

	return foreignCopy{PublicShare: made.PublicShare, AccountPublicKey: shares[w.lost].PublicKey}
}

// otherRule is version with another threshold: the same seats under another
// seat rule.
func otherRule(t *testing.T, version artifacts.VaultManifest) artifacts.VaultManifest {
	t.Helper()

	changed := version
	changed.AccessRule = accessrule.Rule{
		Required:  version.AccessRule.Required,
		Optional:  version.AccessRule.Optional,
		Threshold: version.AccessRule.Threshold + 1,
	}
	require.NoError(t, changed.Validate())

	return changed
}

func TestRestoreShareRefusesWhatTheLibraryDoesNotCheck(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)

	for name, tc := range restoreRefusals(t, world) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			leaves, parts := world.parts(t, world.issuers())
			req := world.restoreRequest(leaves)
			parts = tc.change(&req, parts)

			backend, calls := countingBackend()

			material, err := backend.RestoreShare(t.Context(), req, parts)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, material)

			if tc.want == cbmpc.ErrInvalidAccess { //nolint:errorlint // the table's own sentinel, compared by identity
				require.Zero(t, calls.Load(), "the library was called for versions with different rules")
			}
		})
	}
}

func TestDecryptRestorePartRefusesALeafOfNoSeat(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)
	issuer := world.issuers()[0]

	req := world.decryptRequest(t, issuer)
	req.Leaf = artifacts.NewSeat(uuid.Must(uuid.NewV7()))

	backend, calls := countingBackend()

	part, err := backend.DecryptRestorePart(t.Context(), req, world.recovery[issuer])
	require.ErrorIs(t, err, cbmpc.ErrInvalidAccess)
	require.Nil(t, part)
	require.Zero(t, calls.Load(), "the library was called for a leaf the version does not seat")
}

// Every refusal RestoreShare can make without the library is made before
// the gate is taken, and a nil part is refused like an empty one.
func TestRestoreShareRefusesBeforeTheLibrary(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)

	cases := map[string]struct {
		change func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf
		want   error
	}{
		"fewer parts than leaves": {
			change: func(_ *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf { return parts[:1] },
			want:   cbmpc.ErrInvalidAccess,
		},
		"one leaf twice": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.Leaves[1] = req.Leaves[0]

				return parts
			},
			want: cbmpc.ErrInvalidAccess,
		},
		"a leaf of no seat": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.Leaves[0] = artifacts.NewSeat(uuid.Must(uuid.NewV7()))

				return parts
			},
			want: cbmpc.ErrInvalidAccess,
		},
		"no parts": {
			change: func(req *mpc.RestoreShareRequest, _ []*secret.Buf) []*secret.Buf {
				req.Leaves = nil

				return nil
			},
			want: mpc.ErrPartsRefused,
		},
		"an oversized part": {
			change: func(_ *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				parts[0] = secret.NewBuf(artifacts.MaxRestorePartBytes + 1)

				return parts
			},
			want: mpc.ErrPartsRefused,
		},
		"a nil part": {
			change: func(_ *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				parts[1] = nil

				return parts
			},
			want: mpc.ErrPartsRefused,
		},
		"a short own public share": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.OwnPublicShare = req.OwnPublicShare[:len(req.OwnPublicShare)-1]

				return parts
			},
			want: mpc.ErrShareRefused,
		},
		"a malformed account key": {
			change: func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
				req.AccountPublicKey = req.AccountPublicKey[:len(req.AccountPublicKey)-1]

				return parts
			},
			want: mpc.ErrShareRefused,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			leaves, parts := world.parts(t, world.issuers())
			req := world.restoreRequest(leaves)
			parts = tc.change(&req, parts)

			backend, calls := countingBackend()

			material, err := backend.RestoreShare(t.Context(), req, parts)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, material)
			require.Zero(t, calls.Load(), "the library was called for a restore refused on its own")
		})
	}
}

// Every refusal DecryptRestorePart can make without the library is made
// before the gate is taken, and a nil key is refused like an empty one.
func TestDecryptRestorePartRefusesBeforeTheLibrary(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)
	issuer := world.issuers()[0]

	cases := map[string]struct {
		change func(req *mpc.DecryptPartRequest) *secret.Buf
		want   error
	}{
		"an empty recovery key": {
			change: func(_ *mpc.DecryptPartRequest) *secret.Buf { return secret.NewBuf(0) },
			want:   cbmpc.ErrInvalidBlob,
		},
		"a nil recovery key": {
			change: func(_ *mpc.DecryptPartRequest) *secret.Buf { return nil },
			want:   cbmpc.ErrInvalidBlob,
		},
		"an empty ciphertext": {
			change: func(req *mpc.DecryptPartRequest) *secret.Buf {
				req.Ciphertext = nil

				return world.recovery[issuer]
			},
			want: mpc.ErrShareRefused,
		},
		"an oversized ciphertext": {
			change: func(req *mpc.DecryptPartRequest) *secret.Buf {
				req.Ciphertext = make([]byte, artifacts.MaxBackupCiphertextBytes+1)

				return world.recovery[issuer]
			},
			want: mpc.ErrShareRefused,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := world.decryptRequest(t, issuer)
			key := tc.change(&req)

			backend, calls := countingBackend()

			part, err := backend.DecryptRestorePart(t.Context(), req, key)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, part)
			require.Zero(t, calls.Load(), "the library was called for a decryption refused on its own")
		})
	}
}

// TestRestoreCallsRefuseMalformedInputWithinContractBounds hands the restore
// calls values a hostile hub or issuer can send, each within the lengths the
// contract allows, and expects a verdict from a process that still restores a
// valid copy afterwards.
func TestRestoreCallsRefuseMalformedInputWithinContractBounds(t *testing.T) {
	t.Parallel()

	world := newRestoreWorld(t, 3, 2)
	issuer := world.issuers()[0]

	decrypts := map[string]func(req *mpc.DecryptPartRequest){
		"a 1-byte ciphertext":            func(r *mpc.DecryptPartRequest) { r.Ciphertext = randomBytes(t, 1) },
		"a random ciphertext":            func(r *mpc.DecryptPartRequest) { r.Ciphertext = randomBytes(t, len(r.Ciphertext)) },
		"the ciphertext one short":       func(r *mpc.DecryptPartRequest) { r.Ciphertext = shortened(r.Ciphertext) },
		"a label with one byte appended": func(r *mpc.DecryptPartRequest) { r.Label += "x" },
	}

	for name, change := range decrypts {
		t.Run("decrypt: "+name, func(t *testing.T) {
			t.Parallel()

			req := world.decryptRequest(t, issuer)
			change(&req)

			backend := cbmpc.New()

			var part *secret.Buf

			refusedQuickly(t, mpc.ErrShareRefused, func() error {
				var err error

				part, err = backend.DecryptRestorePart(t.Context(), req, world.recovery[issuer])

				return err
			})
			require.Nil(t, part)
			world.restore(t, backend) // the backend still restores a valid copy
		})
	}

	restores := map[string]func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf{
		"a random part": func(_ *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
			parts[0] = secret.WrapBuf(randomBytes(t, parts[0].Len()))

			return parts
		},
		"a 1-byte part": func(_ *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
			parts[1] = secret.WrapBuf(randomBytes(t, 1))

			return parts
		},
		"a random ciphertext": func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
			req.Ciphertext = randomBytes(t, len(req.Ciphertext))

			return parts
		},
		"a random public blob": func(req *mpc.RestoreShareRequest, parts []*secret.Buf) []*secret.Buf {
			req.PublicShare = randomBytes(t, len(req.PublicShare))

			return parts
		},
	}

	for name, change := range restores {
		t.Run("restore: "+name, func(t *testing.T) {
			t.Parallel()

			leaves, parts := world.parts(t, world.issuers())
			req := world.restoreRequest(leaves)
			parts = change(&req, parts)

			backend := cbmpc.New()

			var material cbmpc.Material

			refusedQuickly(t, mpc.ErrPartsRefused, func() error {
				var err error

				material, err = backend.RestoreShare(t.Context(), req, parts)

				return err
			})
			require.Nil(t, material)
			world.restore(t, backend) // the backend still restores a valid copy
		})
	}
}

func refusedQuickly(t *testing.T, want error, call func() error) {
	t.Helper()

	started := time.Now()
	err := call()
	elapsed := time.Since(started)

	require.ErrorIs(t, err, want)
	require.Less(t, elapsed, hostileCallBound, "the refusal took %s", elapsed)
}
