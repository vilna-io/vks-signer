package secret

import (
	"errors"
	"fmt"
	"io"
	"runtime"

	"github.com/gokern/werr/v2"
)

// errMustNotSerialize marks Buf.MarshalJSON's refusal. It is a package-local
// plain sentinel rather than an errorz value: nothing branches on this
// classification anywhere in the tree — no caller ever holds a *Buf where a
// json.Marshal could plausibly reach it — and pkg/secretbuf is a foundational
// leaf package every layer may import, so it takes on no dependency beyond
// the standard library.
var errMustNotSerialize = errors.New("secret buffers must not be serialized")

// Buf holds secret bytes with an explicit lifetime.
//
// Explicit formatting methods redact secret bytes across fmt verbs, while JSON
// marshaling is refused. Default reflection-based formatting can expose raw
// bytes; String alone does not cover every formatting verb.
//
// Methods take value receivers so a Buf reaches these implementations by
// value as well as by pointer. What they cannot cover is a Buf held in an
// UNEXPORTED struct field: fmt will not call a method on a value it may not
// read, and prints the raw numbers instead. Hold secrets in exported fields.
type Buf struct{ b []byte }

// NewBuf returns a Buf of n zero bytes, ready to be filled in place through
// Bytes -- the shape a key derivation or a random read wants.
func NewBuf(n int) *Buf { return &Buf{b: make([]byte, n)} }

// WrapBuf takes ownership of b; the caller must not retain it.
func WrapBuf(b []byte) *Buf { return &Buf{b: b} }

// Bytes exposes the secret for the one operation that needs it. The result
// aliases the buffer: Zero overwrites what a retained copy of this slice
// points at, which is the point.
func (s *Buf) Bytes() []byte {
	if s == nil {
		return nil
	}

	return s.b
}

// Len reports the secret's length in bytes. A length is not a secret; it is
// on the list of things the signer may log.
func (s *Buf) Len() int {
	if s == nil {
		return 0
	}

	return len(s.b)
}

// Zero overwrites this buffer and keeps it alive across the write.
// It cannot guarantee removal of copies made elsewhere in the managed Go heap.
func (s *Buf) Zero() {
	if s == nil || s.b == nil {
		return
	}

	clear(s.b)

	// Keep the buffer live through the overwrite.
	runtime.KeepAlive(s.b)
}

// redacted is what every rendering of a Buf produces in place of its bytes.
const redacted = "secret.Buf(redacted)"

// String implements fmt.Stringer with a fixed redaction, so %v and %s never
// print the secret's bytes.
func (Buf) String() string { return redacted }

// GoString implements fmt.GoStringer with the same redaction, so %#v is safe
// too.
func (Buf) GoString() string { return redacted }

// Format implements fmt.Formatter, which is what makes the redaction cover
// EVERY verb rather than the five that consult Stringer. fmt reaches a
// Stringer only for %v, %s, %q, %x and %X; %d, %b, %o, %c and %U fall
// through to the reflection printer, which reads the unexported field and
// prints the secret's bytes. Phase 1 shipped that gap and its final review
// named it, so this type closes it here.
//
// fmt consults Formatter before Stringer and GoStringer, so String and
// GoString below are no longer what fmt calls. They stay because they are
// the redaction for every OTHER consumer of those interfaces -- zerolog's
// Stringer field, a template, an explicit call.
//
// The verb is ignored on purpose: a verb-dependent rendering is exactly the
// hole this method exists to close.
func (Buf) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, redacted)
}

// MarshalJSON always fails: encoding/json would otherwise base64-encode the
// secret with no error at all. Failing here turns an accidental
// json.Marshal into a loud error instead of a silent leak.
func (Buf) MarshalJSON() ([]byte, error) {
	return nil, werr.Wrap(errMustNotSerialize)
}
