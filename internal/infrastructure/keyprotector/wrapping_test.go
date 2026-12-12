//nolint:testpackage // exercises the unexported Protector.wrapKey and the kdfVersion and master fields of the protector.
package keyprotector

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// Internal checks cover fresh per-object data keys, master-key zeroization
// and versioned derivation, which round-trip tests alone cannot distinguish.
func newInternalProtector(t *testing.T) *Protector {
	t.Helper()

	dir := t.TempDir()

	// t.TempDir()'s numbered subdirectory is created 0777&^umask, so 0755 in
	// practice, which Open refuses.
	err := os.Chmod(dir, 0o700)
	if err != nil {
		require.FailNow(t, "assertion failed", "Chmod: %v", err)
	}

	path := filepath.Join(dir, "master.key")

	err = Create(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Create: %v", err)
	}

	p, err := Open(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Open: %v", err)
	}

	t.Cleanup(func() { _ = p.Close() })

	return p
}

func TestEachSealGetsItsOwnFreshDEK(t *testing.T) {
	t.Parallel()

	p := newInternalProtector(t)
	aad := secret.KeyAAD(secret.KindMaterial, ids.SignerID(uuid.New()))

	first, err := p.Seal(secret.WrapBuf([]byte("same plaintext")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	second, err := p.Seal(secret.WrapBuf([]byte("same plaintext")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	// Unwrap both data keys: differing ciphertexts alone could result from fresh
	// nonces while accidentally reusing one data key.
	wrap, err := p.wrapKey(p.kdfVersion)
	if err != nil {
		require.FailNow(t, "assertion failed", "wrapKey: %v", err)
	}

	defer wrap.Zero()

	firstDEK := unwrap(t, wrap, first, aad)
	secondDEK := unwrap(t, wrap, second, aad)

	if bytes.Equal(firstDEK, secondDEK) {
		require.FailNow(t, "assertion failed", "two seals used the same data encryption key")
	}

	if len(firstDEK) != chacha20poly1305.KeySize {
		require.FailNow(t, "assertion failed", "the DEK is %d bytes, want %d", len(firstDEK), chacha20poly1305.KeySize)
	}

	if bytes.Equal(firstDEK, p.master.Bytes()) {
		require.FailNow(t, "assertion failed", "the DEK is the master key itself")
	}

	if bytes.Equal(firstDEK, wrap.Bytes()) {
		require.FailNow(t, "assertion failed", "the DEK is the wrapping key itself")
	}
}

func unwrap(t *testing.T, wrap *secret.Buf, sealed secret.Sealed, aad secret.AAD) []byte {
	t.Helper()

	aead, err := chacha20poly1305.NewX(wrap.Bytes())
	if err != nil {
		require.FailNow(t, "assertion failed", "NewX: %v", err)
	}

	dek, err := aead.Open(nil, sealed.DEKNonce, sealed.WrappedDEK, aad.Canonical())
	if err != nil {
		require.FailNow(t, "assertion failed", "unwrapping the DEK: %v", err)
	}

	return dek
}

func TestWrapKeyIsDerivedAndVersioned(t *testing.T) {
	t.Parallel()

	p := newInternalProtector(t)

	one, err := p.wrapKey(1)
	if err != nil {
		require.FailNow(t, "assertion failed", "wrapKey(1): %v", err)
	}

	defer one.Zero()

	two, err := p.wrapKey(2)
	if err != nil {
		require.FailNow(t, "assertion failed", "wrapKey(2): %v", err)
	}

	defer two.Zero()

	// The version is in the HKDF info string, which is what stops a future
	// master-key format from silently decrypting under the old derivation.
	// Only version 1 exists today, so nothing outside this package can
	// observe the difference -- and a derivation that ignored the version
	// passed the entire external suite.
	if bytes.Equal(one.Bytes(), two.Bytes()) {
		require.FailNow(t, "assertion failed", "two KDF versions derive the same wrapping key")
	}

	if bytes.Equal(one.Bytes(), p.master.Bytes()) {
		require.FailNow(t, "assertion failed", "the wrapping key is the master key; no derivation happened")
	}
}

func TestCloseZeroizesTheMasterKey(t *testing.T) {
	t.Parallel()

	p := newInternalProtector(t)

	// Taken before Close: afterwards p.master is nil, so checking through it
	// would pass for a Close that merely dropped the reference and left the
	// master key live in the heap.
	view := p.master.Bytes()

	err := p.Close()
	if err != nil {
		require.FailNow(t, "assertion failed", "Close: %v", err)
	}

	for i, b := range view {
		if b != 0 {
			require.FailNow(t, "assertion failed", "master key byte %d = %d after Close, want 0", i, b)
		}
	}
}

func TestWrapKeyDerivationIsPinnedToItsExactInfoString(t *testing.T) {
	t.Parallel()

	p := newInternalProtector(t)

	got, err := p.wrapKey(1)
	if err != nil {
		require.FailNow(t, "assertion failed", "wrapKey(1): %v", err)
	}

	defer got.Zero()

	// Pin the exact HKDF info bytes because they determine whether persisted
	// ciphertext can be opened. Rebuilding the expected string from production
	// constants would conceal a compatibility break.
	//
	// The construction version and master-key version are independent derivation
	// inputs; changing one must not silently reuse the other's wrapping key.
	want := secret.NewBuf(chacha20poly1305.KeySize)
	defer want.Zero()

	_, err = io.ReadFull(
		hkdf.New(sha256.New, p.master.Bytes(), nil, []byte("vks/keyprotector/v1/1")),
		want.Bytes(),
	)
	if err != nil {
		require.FailNow(t, "assertion failed", "deriving the expected key: %v", err)
	}

	// Compared, never printed: both sides are key material.
	if !bytes.Equal(got.Bytes(), want.Bytes()) {
		require.FailNow(t, "assertion failed", "the wrapping key is no longer derived from "+
			`"vks/keyprotector/v1/1"; every object already sealed under the old `+
			"derivation is now unopenable; both version segments are part of the storage contract")
	}
}

func TestSealAndUnsealRefuseAZeroizedMasterKey(t *testing.T) {
	t.Parallel()

	p := newInternalProtector(t)
	aad := secret.KeyAAD(secret.KindIdentity, ids.SignerID(uuid.New()))

	sealed, err := p.Seal(secret.WrapBuf([]byte("identity key")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	// Exactly the state Close's FIRST statement leaves behind: the master key
	// zeroized, the reference still non-nil. Before usableMaster existed,
	// Seal here succeeded -- deriving its wrapping key by HKDF from
	// thirty-two zero bytes, with no error and no log, producing an object no
	// later Open could ever reproduce the key for. There is no recovery
	// path, so that row is dead permanently, and nothing says so until the
	// first Unseal.
	p.master.Zero()

	_, err = p.Seal(secret.WrapBuf([]byte("more material")), aad)
	if err == nil {
		require.Fail(t, "assertion failed", "Seal succeeded under an all-zero master key")
	}

	_, err = p.Unseal(sealed, aad)
	if err == nil {
		require.Fail(t, "assertion failed", "Unseal succeeded under an all-zero master key")
	}
}

func TestCloseIsAtomicAgainstConcurrentSeals(t *testing.T) {
	t.Parallel()

	const workers = 8

	p := newInternalProtector(t)
	aad := secret.KeyAAD(secret.KindMaterial, ids.SignerID(uuid.New()))

	// A second protector over a copy of the live master key, taken before
	// Close. Every seal that SUCCEEDED must verify under it: one that landed
	// in Close's window would have been sealed under thirty-two zero bytes
	// instead, and would not.
	verifier := newProtector(secret.WrapBuf(append([]byte(nil), p.master.Bytes()...)), p.kdfVersion)
	defer func() { _ = verifier.Close() }()

	var (
		mu      sync.Mutex
		pending sync.WaitGroup
		sealed  []secret.Sealed
	)

	// One seal on this goroutine first, so the loop below always has
	// something to verify even if Close wins every other race.
	first, err := p.Seal(secret.WrapBuf([]byte("material")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	sealed = append(sealed, first)

	// Each worker signals once it is inside its loop, so Close runs while
	// seals are genuinely in flight rather than before they start.
	running := make(chan struct{}, workers)

	for range workers {
		pending.Go(func() {
			for i := range 64 {
				object, sealErr := p.Seal(secret.WrapBuf([]byte("material")), aad)

				if i == 0 {
					running <- struct{}{}
				}

				if sealErr != nil {
					continue
				}

				mu.Lock()
				sealed = append(sealed, object)
				mu.Unlock()
			}
		})
	}

	for range workers {
		<-running
	}

	err = p.Close()
	if err != nil {
		require.Fail(t, "assertion failed", "Close: %v", err)
	}

	pending.Wait()

	for i, object := range sealed {
		_, err := verifier.Unseal(object, aad)
		if err != nil {
			require.FailNow(
				t,
				"assertion failed",
				"seal %d of %d succeeded but does not verify under the master key that was live: "+
					"it was sealed inside Close's window, under a half-zeroized key",
				i,
				len(sealed),
			)
		}
	}
}
