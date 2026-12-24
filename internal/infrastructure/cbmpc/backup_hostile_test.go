package cbmpc_test

import (
	"bytes"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// hostileCallBound is how long one refused call may take.
const hostileCallBound = 5 * time.Second

// TestBackupCallsRefuseMalformedInputWithinContractBounds hands the library
// values a hostile peer can send -- every one within the lengths the share
// backup contract allows -- and expects a verdict, quickly, from a process
// that is still alive and can verify a valid copy afterwards.
func TestBackupCallsRefuseMalformedInputWithinContractBounds(t *testing.T) {
	t.Parallel()

	vault := newBackupVault(t)
	holder := vault.roster[0]
	set := vault.keySet(t, cbmpc.New())
	made := vault.encrypt(t, cbmpc.New(), holder, set)
	elsewhere := vault.otherAccount(t)
	foreign := elsewhere.encrypt(t, cbmpc.New(), holder, elsewhere.keySet(t, cbmpc.New()))

	validKey := set.Entries[0].PublicKey

	// Keys a hostile set could carry for one seat, in EncryptShare's leaves.
	// The flipped key has its FIRST byte flipped: a flip elsewhere can land on
	// another valid key, which encrypts perfectly well to a holder nobody
	// named and which no check of the key alone can refuse.
	keys := map[string][]byte{
		"a 1-byte recovery key":                randomBytes(t, 1),
		"a 65-byte random recovery key":        randomBytes(t, 65),
		"a 1024-byte random recovery key":      randomBytes(t, artifacts.MaxRecoveryPublicKeyBytes),
		"a valid recovery key, byte 0 flipped": flipped(validKey, 0),
		"an all-zero 1024-byte public key":     make([]byte, artifacts.MaxRecoveryPublicKeyBytes),
	}

	// Parts of a copy a hostile holder could send, in VerifyShare.
	copies := map[string]func(req *mpc.VerifyShareRequest){
		"a 1-byte public blob":                func(r *mpc.VerifyShareRequest) { r.PublicShare = randomBytes(t, 1) },
		"a 271-byte random public blob":       func(r *mpc.VerifyShareRequest) { r.PublicShare = randomBytes(t, 271) },
		"a 4096-byte random public blob":      func(r *mpc.VerifyShareRequest) { r.PublicShare = randomBytes(t, 4096) },
		"a valid public blob, one byte short": func(r *mpc.VerifyShareRequest) { r.PublicShare = shortened(r.PublicShare) },
		"the public blob of another account":  func(r *mpc.VerifyShareRequest) { r.PublicShare = foreign.share.PublicShare },
		"a 1-byte ciphertext":                 func(r *mpc.VerifyShareRequest) { r.Ciphertext = randomBytes(t, 1) },
		"a 42079-byte random ciphertext":      func(r *mpc.VerifyShareRequest) { r.Ciphertext = randomBytes(t, 42079) },
		"a 262144-byte random ciphertext": func(r *mpc.VerifyShareRequest) {
			r.Ciphertext = randomBytes(t, artifacts.MaxBackupCiphertextBytes)
		},
		"a valid ciphertext, one byte short": func(r *mpc.VerifyShareRequest) { r.Ciphertext = shortened(r.Ciphertext) },
		"a valid ciphertext, byte 0 flipped": func(r *mpc.VerifyShareRequest) { r.Ciphertext = flipped(r.Ciphertext, 0) },
	}

	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			hostile := set
			hostile.Entries = slices.Clone(set.Entries)
			hostile.Entries[0].PublicKey = key

			var seen []byte

			backend := cbmpc.NewObserved(cbmpc.Observer{
				Waiting:  nil,
				Held:     nil,
				Released: nil,
				Scalar:   func(scalar []byte) { seen = scalar },
			})

			assertRefusedQuickly(t, func() error {
				_, err := backend.EncryptShare(t.Context(), mpc.EncryptShareRequest{
					Leaves: mpc.BackupLeaves{Version: vault.version, KeySet: hostile},
					Label:  made.label,
				}, vault.shares[holder].Material)

				return err
			})
			require.NotEmpty(t, seen, "the refusal came before the scalar was detached")
			require.True(t, isZero(seen), "the detached scalar outlived a refused encryption")
			require.NoError(t, backend.VerifyShare(t.Context(), vault.verifyRequest(made)))
		})
	}

	for name, change := range copies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := vault.verifyRequest(made)
			req.PublicShare = bytes.Clone(req.PublicShare)
			req.Ciphertext = bytes.Clone(req.Ciphertext)
			change(&req)

			backend := cbmpc.New()

			assertRefusedQuickly(t, func() error { return backend.VerifyShare(t.Context(), req) })
			require.NoError(t, backend.VerifyShare(t.Context(), vault.verifyRequest(made)))
		})
	}
}

func assertRefusedQuickly(t *testing.T, call func() error) {
	t.Helper()

	started := time.Now()
	err := call()
	elapsed := time.Since(started)

	require.ErrorIs(t, err, mpc.ErrShareRefused)
	require.Less(t, elapsed, hostileCallBound, "the refusal took %s", elapsed)
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()

	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)

	return b
}

func flipped(b []byte, at int) []byte {
	c := bytes.Clone(b)
	c[at] ^= 0xff

	return c
}

func shortened(b []byte) []byte { return bytes.Clone(b[:len(b)-1]) }
