package keyprotector_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/infrastructure/keyprotector"
)

// secureDir returns a directory the permission check accepts.
//
// t.TempDir() does NOT return one: it creates its numbered subdirectory with
// os.Mkdir(dir, 0777), so under the usual 022 umask it lands at 0755 -- which
// Open refuses, and rightly. Every test below that wants Open to succeed, or
// wants a DIFFERENT reason for it to fail, has to narrow the directory first;
// otherwise the directory check fires first and the test passes for a reason
// it never named. (Measured, not assumed: without this the brief's own
// helper failed with "master key directory mode is 0755, wider than 0700".)
func secureDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	err := os.Chmod(dir, 0o700)
	if err != nil {
		require.FailNow(t, "assertion failed", "Chmod on the temp dir: %v", err)
	}

	return dir
}

func newProtector(t *testing.T) *keyprotector.Protector {
	t.Helper()

	path := filepath.Join(secureDir(t), "master.key")

	err := keyprotector.Create(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Create: %v", err)
	}

	p, err := keyprotector.Open(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Open: %v", err)
	}

	t.Cleanup(func() { _ = p.Close() })

	return p
}

// Each helper returns a COPY with one field changed: AAD is a value type, so
// the original stays intact and every subcase varies exactly one binding.
func withKind(a secret.AAD, v secret.Kind) secret.AAD {
	a.Kind = v

	return a
}

func withSignerID(a secret.AAD, v ids.SignerID) secret.AAD {
	a.SignerID = v

	return a
}

func withAccountID(a secret.AAD, v ids.AccountID) secret.AAD {
	a.AccountID = v

	return a
}

func withEpoch(a secret.AAD, v uint64) secret.AAD {
	a.KeyEpoch = v

	return a
}

func withSuite(a secret.AAD, v protocol.Suite) secret.AAD {
	a.ProtocolSuite = v

	return a
}

func withMaterialFormat(a secret.AAD, v uint64) secret.AAD {
	a.MaterialFormatVersion = v

	return a
}

func TestUnsealRejectsAChangedAAD(t *testing.T) {
	t.Parallel()

	signerID := ids.SignerID(uuid.New())
	accountID := ids.AccountID(uuid.New())

	p := newProtector(t)
	aad := secret.MaterialAAD(signerID, accountID, 1, protocol.SuiteCBMPCEcdsaMPACv1)

	sealed, err := p.Seal(secret.WrapBuf([]byte("key material")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	// One field at a time, so a failure names which binding is missing. An
	// implementation that hashed only signer_id and account_id would pass a
	// single-field test and fail on every other case below.
	cases := map[string]secret.AAD{
		"kind":            withKind(aad, secret.KindIdentity),
		"signer_id":       withSignerID(aad, ids.SignerID(uuid.New())),
		"account_id":      withAccountID(aad, ids.AccountID(uuid.New())),
		"key_epoch":       withEpoch(aad, 2),
		"protocol_suite":  withSuite(aad, protocol.SuiteCBMPCEddsaMPACv1),
		"material_format": withMaterialFormat(aad, 2),
	}

	for name, altered := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := p.Unseal(sealed, altered)
			if err == nil {
				require.FailNow(
					t,
					"assertion failed",
					"Unseal succeeded with %s changed: that field is not in the AAD",
					name,
				)
			}
		})
	}
}

func TestSealAndUnsealRefuseANilBinding(t *testing.T) {
	t.Parallel()

	p := newProtector(t)

	_, err := p.Seal(secret.WrapBuf([]byte("key material")), nil)
	require.Error(t, err)

	sealed, err := p.Seal(secret.WrapBuf([]byte("key material")),
		secret.KeyAAD(secret.KindIdentity, ids.SignerID(uuid.New())))
	require.NoError(t, err)
	_, err = p.Unseal(sealed, nil)
	require.Error(t, err)
}

func TestCanonicalAADDistinguishesAFieldBoundaryShift(t *testing.T) {
	t.Parallel()

	// The reason the AAD goes through vks-core/canonical: with plain
	// concatenation these two produce identical bytes. The kind of b is one
	// byte shorter, and every later field of b takes the bytes a's
	// concatenation has at its place, so the shift reaches the suite.
	a := secret.MaterialAAD(ids.SignerID(uuid.New()), ids.AccountID(uuid.New()), 7, "")
	a.Kind = "ab"

	raw := concatenated(a)
	b := secret.AAD{
		Kind:                  "a",
		SignerID:              ids.SignerID(uuid.UUID(raw[1:17])),
		AccountID:             ids.AccountID(uuid.UUID(raw[17:33])),
		KeyEpoch:              binary.BigEndian.Uint64(raw[33:41]),
		ProtocolSuite:         protocol.Suite(raw[41:42]),
		MaterialFormatVersion: binary.BigEndian.Uint64(raw[42:50]),
	}
	require.Equal(t, raw, concatenated(b), "the two AADs do not collide under plain concatenation")

	if bytes.Equal(a.Canonical(), b.Canonical()) {
		require.FailNow(
			t,
			"assertion failed",
			"two different AADs encode to the same bytes; the encoding is not canonical",
		)
	}
}

// concatenated is the AAD's fields joined without lengths, the encoding the
// canonical one exists to avoid.
func concatenated(a secret.AAD) []byte {
	out := []byte(a.Kind)
	out = append(out, a.SignerID[:]...)
	out = append(out, a.AccountID[:]...)
	out = binary.BigEndian.AppendUint64(out, a.KeyEpoch)
	out = append(out, a.ProtocolSuite...)

	return binary.BigEndian.AppendUint64(out, a.MaterialFormatVersion)
}

func TestOpenRefusesAWorldReadableMasterKey(t *testing.T) {
	t.Parallel()

	// Keep the directory private so rejection depends on the file's permissions.
	dir := secureDir(t)
	path := filepath.Join(dir, "master.key")

	err := keyprotector.Create(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Create: %v", err)
	}

	err = os.Chmod(path, 0o644)
	if err != nil {
		require.FailNow(t, "assertion failed", "Chmod: %v", err)
	}

	_, err = keyprotector.Open(path)
	if err == nil {
		require.FailNow(t, "assertion failed", "Open accepted a 0644 master key")
	}
}

func TestCreateRefusesToOverwriteAnExistingMasterKey(t *testing.T) {
	t.Parallel()

	path := filepath.Join(secureDir(t), "master.key")

	err := keyprotector.Create(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "first Create: %v", err)
	}

	// Overwriting destroys every account this signer holds, and there is
	// no recovery path. Refusing is the whole safety property.
	err = keyprotector.Create(path)
	if err == nil {
		require.FailNow(t, "assertion failed", "Create overwrote an existing master key")
	}
}

func TestEachSealGetsAFreshNonce(t *testing.T) {
	t.Parallel()

	p := newProtector(t)
	aad := secret.KeyAAD(secret.KindIdentity, ids.SignerID(uuid.New()))

	first, err := p.Seal(secret.WrapBuf([]byte("same plaintext")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	second, err := p.Seal(secret.WrapBuf([]byte("same plaintext")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	// Both layers need fresh 192-bit nonces. The wrapping key is reused across
	// objects, so reusing its nonce would compromise confidentiality and authenticity.
	if bytes.Equal(first.Nonce, second.Nonce) {
		require.Fail(t, "assertion failed", "two seals used the same object nonce")
	}

	if bytes.Equal(first.DEKNonce, second.DEKNonce) {
		require.Fail(
			t,
			"assertion failed",
			"two seals used the same DEK nonce, under a wrapping key that never changes",
		)
	}

	// Length is asserted too: a nonce shorter than NonceSizeX cannot be
	// reached through Seal, but a wrong constant would show up here rather
	// than as a panic somewhere downstream.
	for name, nonce := range map[string][]byte{
		"object nonce": first.Nonce,
		"DEK nonce":    first.DEKNonce,
	} {
		if len(nonce) != chacha20poly1305.NonceSizeX {
			require.Fail(
				t,
				"assertion failed",
				"%s is %d bytes, want %d",
				name,
				len(nonce),
				chacha20poly1305.NonceSizeX,
			)
		}
	}
}

func TestSealUnsealRoundTrip(t *testing.T) {
	t.Parallel()

	// The AAD subcases above assert only that Unseal FAILS. A Seal that
	// produced garbage, or an Unseal that always errored, would pass every
	// one of them -- verified by mutation. This test is what makes them mean
	// "the changed field is what broke it" rather than "something broke".
	p := newProtector(t)
	aad := secret.MaterialAAD(ids.SignerID(uuid.New()), ids.AccountID(uuid.New()), 7, protocol.SuiteCBMPCEcdsaMPACv1)

	want := []byte("key material that must survive the round trip")

	sealed, err := p.Seal(secret.WrapBuf(append([]byte(nil), want...)), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	if bytes.Contains(sealed.Ciphertext, want) {
		require.FailNow(t, "assertion failed", "the plaintext is present verbatim in the ciphertext")
	}

	got, err := p.Unseal(sealed, aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Unseal with the unchanged AAD: %v", err)
	}

	if !bytes.Equal(got.Bytes(), want) {
		require.FailNow(t, "assertion failed", "round trip returned %d bytes, want %d", got.Len(), len(want))
	}
}

func TestAnotherMasterKeyCannotUnseal(t *testing.T) {
	t.Parallel()

	aad := secret.KeyAAD(secret.KindIdentity, ids.SignerID(uuid.New()))

	sealed, err := newProtector(t).Seal(secret.WrapBuf([]byte("identity key")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	// Sealed data cannot be opened with a different master key.
	_, err = newProtector(t).Unseal(sealed, aad)
	if err == nil {
		require.FailNow(t, "assertion failed", "a different master key unsealed the object")
	}
}

func TestUnsealRejectsATamperedCiphertext(t *testing.T) {
	t.Parallel()

	p := newProtector(t)
	aad := secret.KeyAAD(secret.KindEncryption, ids.SignerID(uuid.New()))

	sealed, err := p.Seal(secret.WrapBuf([]byte("hpke private key")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	tampered := sealed
	tampered.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	tampered.Ciphertext[0] ^= 0x01

	_, err = p.Unseal(tampered, aad)
	if err == nil {
		require.FailNow(t, "assertion failed", "Unseal accepted a ciphertext with one bit flipped")
	}

	swapped := sealed
	swapped.WrappedDEK = append([]byte(nil), sealed.WrappedDEK...)
	swapped.WrappedDEK[0] ^= 0x01

	_, err = p.Unseal(swapped, aad)
	if err == nil {
		require.FailNow(t, "assertion failed", "Unseal accepted a wrapped DEK with one bit flipped")
	}
}

func TestUnsealRejectsAForeignWrappedDEK(t *testing.T) {
	t.Parallel()

	p := newProtector(t)
	first := secret.KeyAAD(secret.KindIdentity, ids.SignerID(uuid.New()))
	second := secret.KeyAAD(secret.KindEncryption, ids.SignerID(uuid.New()))

	a, err := p.Seal(secret.WrapBuf([]byte("first secret")), first)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	b, err := p.Seal(secret.WrapBuf([]byte("second secret")), second)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	// One object's wrapped DEK presented as another's, both sealed under the
	// same master key -- the substitution the AAD on the WRAPPING layer is
	// there to name rather than leave to the outer decryption failing by
	// luck.
	graft := a
	graft.WrappedDEK = b.WrappedDEK
	graft.DEKNonce = b.DEKNonce

	_, err = p.Unseal(graft, first)
	if err == nil {
		require.FailNow(t, "assertion failed", "Unseal accepted another object's wrapped DEK")
	}
}

func TestUnsealRejectsAMalformedSealedInsteadOfPanicking(t *testing.T) {
	t.Parallel()

	p := newProtector(t)
	aad := secret.KeyAAD(secret.KindMaterial, ids.SignerID(uuid.New()))

	sealed, err := p.Seal(secret.WrapBuf([]byte("material")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	// chacha20poly1305.Open PANICS on a nonce of the wrong length. A storage
	// row that lost or truncated a column must fail one unseal, not take the
	// process down -- and a panic here would skip every zeroization defer up
	// the stack.
	empty := secret.Sealed{
		KDFVersion: 1, WrappedDEK: nil, DEKNonce: nil, Nonce: nil, Ciphertext: nil,
	}

	cases := map[string]secret.Sealed{
		"all empty":        empty,
		"short nonce":      withNonce(sealed, sealed.Nonce[:8]),
		"long nonce":       withNonce(sealed, append(append([]byte(nil), sealed.Nonce...), 0)),
		"short dek nonce":  withDEKNonce(sealed, sealed.DEKNonce[:8]),
		"empty ciphertext": withCiphertext(sealed, nil),
		"empty dek":        withWrappedDEK(sealed, nil),
		"wrong kdf":        withKDFVersion(sealed, 2),
	}

	for name, malformed := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := p.Unseal(malformed, aad)
			if err == nil {
				require.FailNow(t, "assertion failed", "Unseal accepted a malformed sealed object (%s)", name)
			}
		})
	}
}

func TestClosedProtectorSealsAndUnsealsNothing(t *testing.T) {
	t.Parallel()

	p := newProtector(t)
	aad := secret.KeyAAD(secret.KindIdentity, ids.SignerID(uuid.New()))

	sealed, err := p.Seal(secret.WrapBuf([]byte("identity key")), aad)
	if err != nil {
		require.FailNow(t, "assertion failed", "Seal: %v", err)
	}

	err = p.Close()
	if err != nil {
		require.FailNow(t, "assertion failed", "Close: %v", err)
	}

	// Close zeroizes the master key. Continuing to work afterwards would mean
	// it had not.
	_, err = p.Seal(secret.WrapBuf([]byte("another")), aad)
	if err == nil {
		require.FailNow(t, "assertion failed", "Seal succeeded on a closed protector")
	}

	_, err = p.Unseal(sealed, aad)
	if err == nil {
		require.FailNow(t, "assertion failed", "Unseal succeeded on a closed protector")
	}

	// Close is idempotent: a deferred Close plus an explicit one is the
	// normal shape and must not fail the second time.
	err = p.Close()
	if err != nil {
		require.FailNow(t, "assertion failed", "second Close: %v", err)
	}
}

func TestOpenRefusesAGroupAccessibleDirectory(t *testing.T) {
	t.Parallel()

	dir := secureDir(t)
	path := filepath.Join(dir, "master.key")

	err := keyprotector.Create(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Create: %v", err)
	}

	// 0750 is the interesting case, not 0755: a group-writable directory lets
	// someone else replace the master key file wholesale, which the file's own
	// 0600 does not prevent. "Wider than 0700" is the documented contract, so
	// any bit outside 0700 is refused rather than only the world bits.
	for _, mode := range []os.FileMode{0o750, 0o770, 0o755} {
		err = os.Chmod(dir, mode)
		if err != nil {
			require.FailNow(t, "assertion failed", "Chmod %#o: %v", mode, err)
		}

		_, err = keyprotector.Open(path)
		if err == nil {
			require.Fail(t, "assertion failed", "Open accepted a %#o directory", mode)
		}
	}
}

func TestOpenRejectsInvalidMasterKeyFiles(t *testing.T) {
	t.Parallel()

	dir := secureDir(t)

	missing := filepath.Join(dir, "absent.key")

	_, err := keyprotector.Open(missing)
	if err == nil {
		require.Fail(t, "assertion failed", "Open accepted a missing master key")
	}

	notAFile := filepath.Join(dir, "subdir")

	err = os.Mkdir(notAFile, 0o700)
	if err != nil {
		require.FailNow(t, "assertion failed", "Mkdir: %v", err)
	}

	_, err = keyprotector.Open(notAFile)
	if err == nil {
		require.Fail(t, "assertion failed", "Open accepted a directory as a master key")
	}

	truncated := filepath.Join(dir, "truncated.key")

	err = os.WriteFile(truncated, []byte{0x01, 0x02, 0x03}, 0o600)
	if err != nil {
		require.FailNow(t, "assertion failed", "WriteFile: %v", err)
	}

	_, err = keyprotector.Open(truncated)
	if err == nil {
		require.Fail(t, "assertion failed", "Open accepted a master key of the wrong length")
	}

	future := filepath.Join(dir, "future.key")

	err = os.WriteFile(future, append([]byte{0x02}, make([]byte, 32)...), 0o600)
	if err != nil {
		require.FailNow(t, "assertion failed", "WriteFile: %v", err)
	}

	_, err = keyprotector.Open(future)
	if err == nil {
		require.Fail(t, "assertion failed", "Open accepted an unsupported KDF version")
	}
}

func TestCreateWritesAPrivateMasterKey(t *testing.T) {
	t.Parallel()

	path := filepath.Join(secureDir(t), "master.key")

	err := keyprotector.Create(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Create: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Stat: %v", err)
	}

	if perm := info.Mode().Perm(); perm != 0o600 {
		require.Fail(t, "assertion failed", "master key file mode is %#o, want 0600", perm)
	}

	// uvarint(1) is one byte, so the whole file is 33. Asserting the size
	// rather than the bytes: the bytes are the secret.
	if got := info.Size(); got != 33 {
		require.Fail(t, "assertion failed", "master key file is %d bytes, want 33", got)
	}
}

func withNonce(sealed secret.Sealed, v []byte) secret.Sealed {
	sealed.Nonce = v

	return sealed
}

func withDEKNonce(sealed secret.Sealed, v []byte) secret.Sealed {
	sealed.DEKNonce = v

	return sealed
}

func withCiphertext(sealed secret.Sealed, v []byte) secret.Sealed {
	sealed.Ciphertext = v

	return sealed
}

func withWrappedDEK(sealed secret.Sealed, v []byte) secret.Sealed {
	sealed.WrappedDEK = v

	return sealed
}

func withKDFVersion(sealed secret.Sealed, v uint64) secret.Sealed {
	sealed.KDFVersion = v

	return sealed
}

// TestCreateMakesItsDirectoryAtTheModeOpenRequires pins the half of the
// master key's protection that is not the file: Open refuses a directory
// wider than 0700, because 0600 on the file does not stop someone who can
// write the directory from replacing the file wholesale. A `vks-signer init`
// on a machine with no .signer yet has to produce both, and the package that
// enforces the directory's mode is the one that should create it -- the
// alternative puts an os.Mkdir in an entrypoint, where the same mode would
// be maintained a second time, out of sight of the check that reads it.
//
// The assertion is Open succeeding, not a mode comparison: the mode is a
// means, and what must hold is that Create and Open agree.
func TestCreateMakesItsDirectoryAtTheModeOpenRequires(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(secureDir(t), "signer")
	path := filepath.Join(dir, "master.key")

	err := keyprotector.Create(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Create into a directory that does not exist yet: %v", err)
	}

	prot, err := keyprotector.Open(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Open on the master key Create just wrote: %v", err)
	}

	t.Cleanup(func() { _ = prot.Close() })
}

// TestCreateLeavesAnExistingDirectoryAlone is the other half, and it is not
// implied by the first. A Create that chmod'd its directory into shape would
// pass the test above and silently narrow -- or widen -- a directory the
// operator set deliberately. Widening is the dangerous direction, so the
// fixture is a directory Open would refuse: Create must accept it, and Open
// must still refuse it afterwards.
func TestCreateLeavesAnExistingDirectoryAlone(t *testing.T) {
	t.Parallel()

	dir := secureDir(t)

	err := os.Chmod(dir, 0o755)
	if err != nil {
		require.FailNow(t, "assertion failed", "Chmod: %v", err)
	}

	path := filepath.Join(dir, "master.key")

	err = keyprotector.Create(path)
	if err != nil {
		require.FailNow(t, "assertion failed", "Create into an existing directory: %v", err)
	}

	_, err = keyprotector.Open(path)
	if err == nil {
		require.FailNow(
			t,
			"assertion failed",
			"Open accepted a master key in a 0755 directory; Create must not have changed its mode",
		)
	}
}
