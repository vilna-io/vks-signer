package keyprotector

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/gokern/werr/v2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

const (
	// masterKeySize matches XChaCha20-Poly1305's 256-bit key size.
	masterKeySize = 32

	// currentKDFVersion is written into new master-key files so each file records
	// its derivation version independently of the running build.
	currentKDFVersion uint64 = 1

	// constructionVersion identifies the AEAD/KDF layout independently of the
	// master-key version. Both enter HKDF info, allowing construction changes to
	// remain distinct from key rotation without changing the storage schema.
	constructionVersion = "v1"

	// masterKeyFileMode and masterKeyDirMode are the widest permissions Open
	// accepts. The checks below are `perm &^ mode != 0` -- "carries a bit
	// this mode does not" -- so they say "wider than 0600" directly rather
	// than through a separately maintained mask.
	masterKeyFileMode os.FileMode = 0o600
	masterKeyDirMode  os.FileMode = 0o700
)

// Protector seals and unseals objects under one local master key.
//
// It is safe for concurrent use. The lock is not about throughput -- it is
// what makes Close atomic against a Seal in flight. Without it, Close's two
// steps (zeroize the master, drop the reference) leave a window in which Seal
// still sees a non-nil master, derives its wrapping key by HKDF from
// thirty-two zero bytes, and SUCCEEDS: nothing errors, nothing logs, and the
// object is sealed under a key no later Open can reproduce. There is no
// recovery path, so that row is dead permanently, and the symptom does not
// appear until the first Unseal. A protector opened at start-up and closed at
// shutdown while a ceremony runs has exactly that shape.
type Protector struct {
	mu         sync.RWMutex
	master     *secret.Buf
	kdfVersion uint64
}

// newProtector keeps the struct literal in one place, so the zero mutex is
// written once rather than at every construction site.
func newProtector(master *secret.Buf, version uint64) *Protector {
	return &Protector{mu: sync.RWMutex{}, master: master, kdfVersion: version}
}

// Create writes a new master key with mode 0600 and creates a missing parent
// directory with mode 0700. It refuses to overwrite an existing file: replacing
// the key would make existing sealed data unreadable.
//
// The file contains uvarint(kdf_version) followed by 32 random bytes. Failed
// writes leave the file for explicit inspection rather than risking deletion
// of key material; Open rejects incomplete files.
func Create(path string) error {
	key := secret.NewBuf(masterKeySize)
	defer key.Zero()

	_, err := rand.Read(key.Bytes())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.BackendFailure, err), "reading randomness for a master key")
	}

	err = ensureDir(filepath.Dir(path))
	if err != nil {
		return err
	}

	//nolint:forbidigo,gosec // O_EXCL creation prevents key replacement; G304: the path is operator configuration
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, masterKeyFileMode)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "creating the master key file")
	}

	writeErr := writeMasterKey(file, key)

	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}

	if closeErr != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, closeErr), "closing the master key file")
	}

	return syncDir(filepath.Dir(path))
}

// ensureDir creates the directory holding the master key at 0700 when it is
// absent, and accepts one that already exists.
//
// It exists so that `vks-signer init` on a machine with no data directory
// produces both halves of the master key's protection. The mode is not
// incidental: Open REFUSES a directory wider than 0700, because 0600 on the
// file does not stop someone who can write the directory from replacing the
// file wholesale. Putting the creation in a caller would maintain that mode
// in a second place, out of sight of the check that reads it.
//
// os.Mkdir rather than os.MkdirAll, deliberately: MkdirAll builds a whole
// tree for a mistyped path and reports success, while a single level fails
// unless the parent the operator named actually exists.
//
// An existing directory is left exactly as it is, mode included. Creating a
// master key is not the moment to change the permissions of a directory
// someone else set, and Open is where a too-wide one is refused -- silently
// narrowing it here would hide that refusal rather than earn it.
func ensureDir(dir string) error {
	//nolint:forbidigo // private custody directory; Mkdir so no parents are built
	err := os.Mkdir(dir, masterKeyDirMode)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "creating the master key directory")
	}

	return nil
}

// syncDir persists the directory entry naming a newly created master key.
// Syncing file contents alone does not make that entry durable across a crash.
func syncDir(dir string) error {
	//nolint:gosec // G304: the custody directory is operator configuration
	handle, err := os.Open(dir)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "opening the master key directory")
	}

	defer func() { _ = handle.Close() }()

	err = handle.Sync()
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "flushing the master key directory")
	}

	return nil
}

// writeMasterKey writes the version prefix and the key as two writes, so the
// key is never copied into a joined buffer that would then need zeroizing of
// its own.
func writeMasterKey(file *os.File, key *secret.Buf) error {
	_, err := file.Write(binary.AppendUvarint(nil, currentKDFVersion))
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "writing the master key version")
	}

	_, err = file.Write(key.Bytes())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "writing the master key")
	}

	err = file.Sync()
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "flushing the master key file")
	}

	return nil
}

// Open loads the master key, requiring file permissions no wider than 0600 and
// directory permissions no wider than 0700.
func Open(path string) (*Protector, error) {
	stat, err := statMasterKey(path)
	if err != nil {
		return nil, err
	}

	err = stat.checkPermissions()
	if err != nil {
		return nil, err
	}

	//nolint:gosec // G304: the master-key path is operator configuration
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the master key file")
	}

	version, prefix := binary.Uvarint(raw)
	if prefix <= 0 {
		return nil, werr.Wrapf(errorz.StorageFailure, "master key file carries no readable KDF version")
	}

	if version != currentKDFVersion {
		return nil, werr.Wrapf(
			errorz.StorageFailure,
			"master key file declares KDF version %d; this build implements %d",
			version,
			currentKDFVersion,
		)
	}

	if got := len(raw) - prefix; got != masterKeySize {
		return nil, werr.Wrapf(errorz.StorageFailure, "master key is %d bytes, want %d", got, masterKeySize)
	}

	return newProtector(secret.WrapBuf(raw[prefix:]), version), nil
}

// masterKeyStat is what Open learns about the master key before reading it:
// the file, and the directory holding it. A struct rather than two
// os.FileInfo results, which nothing at a call site tells apart.
type masterKeyStat struct {
	file os.FileInfo
	dir  os.FileInfo
}

// statMasterKey resolves the key file and its containing directory.
func statMasterKey(path string) (masterKeyStat, error) {
	info, err := os.Stat(path)
	if err != nil {
		return masterKeyStat{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "stat on the master key file")
	}

	// This guard buys a better ERROR MESSAGE, not a different outcome:
	// os.ReadFile on a directory fails on its own, so removing this reddens
	// no test and changes no behaviour. It is here so an operator who points
	// the config at a directory is told that, rather than being told a read
	// failed. Do not "simplify" it away believing it is load-bearing, and do
	// not add a test pinning an error string to prove that it is.
	if !info.Mode().IsRegular() {
		return masterKeyStat{}, werr.Wrapf(errorz.StorageFailure, "master key path is not a regular file")
	}

	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return masterKeyStat{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "stat on the master key directory")
	}

	return masterKeyStat{file: info, dir: dirInfo}, nil
}

// checkPermissions rejects keys readable by others and directories writable
// by others. File permissions alone cannot prevent replacement through the
// parent directory.
func (m masterKeyStat) checkPermissions() error {
	if perm := m.file.Mode().Perm(); perm&^masterKeyFileMode != 0 {
		return werr.Wrapf(
			errorz.StorageFailure,
			"master key file mode is %#o, wider than %#o",
			perm,
			masterKeyFileMode,
		)
	}

	if perm := m.dir.Mode().Perm(); perm&^masterKeyDirMode != 0 {
		return werr.Wrapf(
			errorz.StorageFailure,
			"master key directory mode is %#o, wider than %#o",
			perm,
			masterKeyDirMode,
		)
	}

	return nil
}

// Seal encrypts with a fresh data key and wraps that key under a master-key
// derivation. Both encryption layers authenticate the canonical bytes of the
// supplied binding.
func (p *Protector) Seal(plaintext *secret.Buf, aad secret.Binding) (secret.Sealed, error) {
	if p == nil {
		return secret.Sealed{}, werr.Wrapf(errorz.StorageFailure, "key protector is closed")
	}

	// Held for the whole function: the master key is read inside wrapKey,
	// after several other steps, and a Close between the check and that read
	// is the failure this lock exists to prevent.
	p.mu.RLock()
	defer p.mu.RUnlock()

	err := p.usableMaster()
	if err != nil {
		return secret.Sealed{}, err
	}

	if plaintext == nil {
		return secret.Sealed{}, werr.Wrapf(errorz.BackendFailure, "nothing to seal")
	}
	if aad == nil {
		return secret.Sealed{}, werr.Wrapf(errorz.BackendFailure, "sealing needs a binding")
	}

	binding := aad.Canonical()

	dek := secret.NewBuf(chacha20poly1305.KeySize)
	defer dek.Zero()

	_, err = rand.Read(dek.Bytes())
	if err != nil {
		return secret.Sealed{}, werr.Wrapf(
			errors.Join(errorz.BackendFailure, err),
			"reading randomness for a data encryption key",
		)
	}

	object, err := sealUnder(dek, plaintext.Bytes(), binding)
	if err != nil {
		return secret.Sealed{}, err
	}

	// The defer precedes the error check on purpose: Zero is nil-safe, and
	// registering it first means no return path can leave a derived key live.
	wrapKey, err := p.wrapKey(p.kdfVersion)
	defer wrapKey.Zero()

	if err != nil {
		return secret.Sealed{}, err
	}

	wrapped, err := sealUnder(wrapKey, dek.Bytes(), binding)
	if err != nil {
		return secret.Sealed{}, err
	}

	return secret.Sealed{
		KDFVersion: p.kdfVersion,
		WrappedDEK: wrapped.ciphertext,
		DEKNonce:   wrapped.nonce,
		Nonce:      object.nonce,
		Ciphertext: object.ciphertext,
	}, nil
}

// Unseal reverses Seal. It returns DECRYPTION_FAILED for every authentication
// failure without saying which layer failed: the caller cannot act on the
// difference, and naming it would tell an attacker which half of a tampered
// row was rejected.
func (p *Protector) Unseal(sealed secret.Sealed, aad secret.Binding) (*secret.Buf, error) {
	if p == nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "key protector is closed")
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	err := p.usableMaster()
	if err != nil {
		return nil, err
	}

	err = validateUnsealInput(sealed, aad)
	if err != nil {
		return nil, err
	}

	if sealed.KDFVersion != p.kdfVersion {
		return nil, werr.Wrapf(
			errorz.StorageFailure,
			"sealed object was written under KDF version %d; this master key is version %d",
			sealed.KDFVersion,
			p.kdfVersion,
		)
	}

	binding := aad.Canonical()

	// Same shape as Seal: the defer is registered before the error is
	// checked, because Zero is nil-safe and no return path may skip it.
	wrapKey, err := p.wrapKey(sealed.KDFVersion)
	defer wrapKey.Zero()

	if err != nil {
		return nil, err
	}

	wrapAEAD, err := chacha20poly1305.NewX(wrapKey.Bytes())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "constructing the DEK wrapping cipher")
	}

	dekBytes, err := wrapAEAD.Open(nil, sealed.DEKNonce, sealed.WrappedDEK, binding)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "unsealing")
	}

	dek := secret.WrapBuf(dekBytes)
	defer dek.Zero()

	aead, err := chacha20poly1305.NewX(dek.Bytes())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "constructing the object cipher")
	}

	plaintext, err := aead.Open(nil, sealed.Nonce, sealed.Ciphertext, binding)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "unsealing")
	}

	return secret.WrapBuf(plaintext), nil
}

// Close zeroizes the master key and makes every later Seal and Unseal fail.
func (p *Protector) Close() error {
	if p == nil {
		return nil
	}

	// The write lock is what makes the two steps below one step as far as any
	// other goroutine is concerned. See the type comment.
	p.mu.Lock()
	defer p.mu.Unlock()

	p.master.Zero()
	p.master = nil

	return nil
}

// usableMaster reports why this protector cannot be used, or nil.
//
// An ALL-ZERO master is refused as well as a nil one. That is the state a
// half-completed Close leaves behind, and sealing under it would be silent under
// a key nothing could reproduce; Create writes crypto/rand
// bytes, so thirty-two zeroes is never a legitimate master key. The caller
// must hold at least the read lock.
func (p *Protector) usableMaster() error {
	if p.master == nil {
		return werr.Wrapf(errorz.StorageFailure, "key protector is closed")
	}

	if isAllZero(p.master.Bytes()) {
		return werr.Wrapf(errorz.StorageFailure, "master key is zeroized; the key protector is closed")
	}

	return nil
}

// isAllZero reports whether b is entirely zero bytes. Not constant-time on
// purpose: it examines this process's own master key, not an attacker's
// input, and the answer is already public (a protector either works or does
// not).
func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}

	return true
}

// validateUnsealInput refuses a missing binding before the sealed object's
// own shape is checked.
func validateUnsealInput(sealed secret.Sealed, aad secret.Binding) error {
	if aad == nil {
		return werr.Wrapf(errorz.BackendFailure, "unsealing needs a binding")
	}

	return validateSealed(sealed)
}

// validate rejects a Sealed whose shape cannot be fed to the AEAD.
// chacha20poly1305 PANICS on a nonce of the wrong length, so a storage row
// that lost a column would take the process down instead of failing one
// unseal.
func validateSealed(sealed secret.Sealed) error {
	if len(sealed.Nonce) != chacha20poly1305.NonceSizeX {
		return werr.Wrapf(
			secret.ErrSealedShapeInvalid,
			"sealed object has a %d-byte nonce, want %d",
			len(sealed.Nonce),
			chacha20poly1305.NonceSizeX,
		)
	}

	if len(sealed.DEKNonce) != chacha20poly1305.NonceSizeX {
		return werr.Wrapf(
			secret.ErrSealedShapeInvalid,
			"sealed object has a %d-byte DEK nonce, want %d",
			len(sealed.DEKNonce),
			chacha20poly1305.NonceSizeX,
		)
	}

	if len(sealed.WrappedDEK) == 0 || len(sealed.Ciphertext) == 0 {
		return werr.Wrapf(secret.ErrSealedShapeInvalid, "sealed object is missing a ciphertext")
	}

	return nil
}

// layer is one AEAD layer's output. It is a struct rather than two []byte
// results because nothing at a call site distinguishes two byte slices, and
// swapping a ciphertext with its nonce is a silent corruption rather than a
// compile error.
type layer struct {
	ciphertext []byte
	nonce      []byte
}

// sealUnder encrypts with a fresh random 192-bit XChaCha20-Poly1305 nonce,
// avoiding a persisted nonce counter.
func sealUnder(key *secret.Buf, plaintext, binding []byte) (layer, error) {
	aead, err := chacha20poly1305.NewX(key.Bytes())
	if err != nil {
		return layer{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "constructing the cipher")
	}

	nonce := make([]byte, chacha20poly1305.NonceSizeX)

	_, err = rand.Read(nonce)
	if err != nil {
		return layer{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "reading randomness for a nonce")
	}

	return layer{ciphertext: aead.Seal(nil, nonce, plaintext, binding), nonce: nonce}, nil
}

// wrapKey derives a wrapping key using both construction and master-key
// versions. The exact HKDF info bytes are a persistent-ciphertext compatibility
// boundary; changing them requires migrating already sealed objects.
func (p *Protector) wrapKey(version uint64) (*secret.Buf, error) {
	info := fmt.Sprintf("vks/keyprotector/%s/%d", constructionVersion, version)

	key := secret.NewBuf(chacha20poly1305.KeySize)

	_, err := io.ReadFull(hkdf.New(sha256.New, p.master.Bytes(), nil, []byte(info)), key.Bytes())
	if err != nil {
		key.Zero()

		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "deriving the DEK wrapping key")
	}

	return key, nil
}
