package secret

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ErrSealedShapeInvalid marks a Sealed value whose fields cannot be fed to
// the AEAD it was encrypted with -- a nonce of the wrong length, or an empty
// wrapped DEK or ciphertext. It is a plain sentinel, not an errorz value:
// nothing outside workers/announcementresponder's native-execution classification
// (classifyExecution's stale table) ever branches on it, and that consumer
// never crosses an HTTP boundary. Unlike a decode failure (StorageFailure,
// above), this is a shape a caller handed the protector directly -- keyprotector.Unseal's
// validateSealed is this sentinel's only raiser -- so it stays permanent
// rather than retryable: no amount of retrying repairs a Sealed whose own
// dimensions cannot be an AEAD's inputs.
var ErrSealedShapeInvalid = errors.New("secret: sealed object has a shape no AEAD can open")

// Sealed is what goes to storage. It carries no key material and is safe to
// log by shape (lengths), never by content.
//
// The global constraint names full ciphertext blobs alongside key material,
// so Sealed redacts the same way secretbuf.Buf does: every fmt verb renders
// the shape, and MarshalJSON fails. Storage does not go through JSON --
// Encode and DecodeSealed below render it through vks-core/canonical -- so a
// json.Marshal of a Sealed is an accident, and failing is the right answer to
// an accident.
type Sealed struct {
	KDFVersion uint64
	WrappedDEK []byte
	DEKNonce   []byte
	Nonce      []byte
	Ciphertext []byte
}

// String renders a Sealed by shape. Lengths are on the list of things the
// signer may log; the bytes are not.
func (s Sealed) String() string {
	return fmt.Sprintf("secret.Sealed(kdf=%d wrapped_dek=%dB dek_nonce=%dB nonce=%dB ciphertext=%dB)",
		s.KDFVersion, len(s.WrappedDEK), len(s.DEKNonce), len(s.Nonce), len(s.Ciphertext))
}

// GoString renders the same shape for %#v.
func (s Sealed) GoString() string { return s.String() }

// Format implements fmt.Formatter so the shape-only rendering covers every
// verb, not just the five that consult Stringer -- %d on a Sealed would
// otherwise print the ciphertext as decimal bytes. Same mechanism, and same
// reason, as secretbuf.Buf.
func (s Sealed) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.String())
}

// MarshalJSON always fails: encoding/json would base64-encode the ciphertext
// with no error at all.
func (Sealed) MarshalJSON() ([]byte, error) {
	return nil, werr.Wrapf(errorz.BackendFailure, "secret.Sealed must not be serialized as JSON")
}

// Encode renders a Sealed for storage through vks-core/canonical -- the
// module's one encoder, so this file does not become a second one. Five bytea
// columns would have been the alternative, doubled for the two long-lived
// keys.
//
// The field ORDER here is the storage format. Changing it makes every row
// already written unreadable, and there is no recovery path.
func (s Sealed) Encode() []byte {
	return canonical.New().
		Uint64(s.KDFVersion).
		Bytes(s.WrappedDEK).
		Bytes(s.DEKNonce).
		Bytes(s.Nonce).
		Bytes(s.Ciphertext).
		Finish()
}

// DecodeSealed is Encode's inverse. It CLONES every field, and the clone is
// not optional: canonical's decoder returns sub-slices of the input, so
// without it a Sealed keeps pointing into whatever buffer the caller passed.
// In this service that buffer comes from a database driver -- pgx v5.10.0
// happens to copy each bytea into a fresh slice on scan
// (pgtype.scanPlanBinaryBytesToBytes), so today nothing downstream reuses it,
// but that is the driver's choice and not a guarantee this function may
// depend on. TestDecodeSealedDoesNotAliasItsInput pins the property without
// depending on it.
func DecodeSealed(b []byte) (Sealed, error) {
	dec, err := canonical.NewDecoder(b)
	if err != nil {
		return Sealed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a sealed object")
	}

	version, err := dec.Uint64()
	if err != nil {
		return Sealed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a sealed object's KDF version")
	}

	wrappedDEK, err := dec.Bytes()
	if err != nil {
		return Sealed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a sealed object's wrapped DEK")
	}

	dekNonce, err := dec.Bytes()
	if err != nil {
		return Sealed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a sealed object's DEK nonce")
	}

	nonce, err := dec.Bytes()
	if err != nil {
		return Sealed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a sealed object's nonce")
	}

	ciphertext, err := dec.Bytes()
	if err != nil {
		return Sealed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a sealed object's ciphertext")
	}

	// Finish is what refuses a blob carrying more than these five fields, or
	// trailing bytes after them -- an input that was not produced by Encode.
	err = dec.Finish()
	if err != nil {
		return Sealed{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a sealed object")
	}

	return Sealed{
		KDFVersion: version,
		WrappedDEK: slices.Clone(wrappedDEK),
		DEKNonce:   slices.Clone(dekNonce),
		Nonce:      slices.Clone(nonce),
		Ciphertext: slices.Clone(ciphertext),
	}, nil
}
