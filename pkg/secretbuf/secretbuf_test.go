package secretbuf_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

func TestBufDoesNotLeakThroughFormattingOrJSON(t *testing.T) {
	t.Parallel()

	secret := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	buf := secretbuf.Wrap(slices.Clone(secret))

	// Every position fmt can reach. %v is the one that matters: it is what a
	// structured logger uses for an unknown type, and it is what prints raw
	// bytes when String is absent.
	rendered := []string{
		fmt.Sprintf("%v", buf),
		fmt.Sprintf("%s", buf),
		fmt.Sprintf("%#v", buf),
		fmt.Sprintf("%v", *buf),
		fmt.Sprintf("%v", struct{ Key *secretbuf.Buf }{buf}),
		fmt.Sprintf("%v", []*secretbuf.Buf{buf}),
		werr.Wrapf(errors.New("wrapping"), "%v", buf).Error(),
	}

	for i, got := range rendered {
		if strings.Contains(got, "222") || strings.Contains(got, "deadbeef") {
			require.Fail(t, "assertion failed", "rendering %d leaked key bytes: %q", i, got)
		}
	}

	_, err := json.Marshal(buf)
	if err == nil {
		require.Fail(
			t,
			"assertion failed",
			"json.Marshal(*Buf) succeeded; it must fail loudly instead of emitting base64",
		)
	}
}

func TestZeroOverwritesTheBuffer(t *testing.T) {
	t.Parallel()

	buf := secretbuf.Wrap([]byte{1, 2, 3, 4})
	view := buf.Bytes()
	buf.Zero()

	// Asserting through the slice taken BEFORE Zero: checking buf.Bytes()
	// afterwards would pass for an implementation that merely dropped the
	// reference, which is not zeroization.
	for i, b := range view {
		if b != 0 {
			require.Fail(t, "assertion failed", "byte %d = %d after Zero, want 0", i, b)
		}
	}
}

// redactedRendering is what every rendering of a Buf must produce, whatever
// the verb. Spelled out here rather than imported so the test states the
// contract independently of the constant the implementation happens to use.
const redactedRendering = "secretbuf.Buf(redacted)"

func TestBufDoesNotLeakThroughNumericVerbs(t *testing.T) {
	t.Parallel()

	buf := secretbuf.Wrap([]byte{0xde, 0xad, 0xbe, 0xef})

	// fmt consults Stringer for %v, %s, %q, %x and %X only. Every other verb
	// falls through to the reflection printer, which reads the unexported
	// field and prints raw bytes -- phase 1 shipped exactly this gap
	// and its final review named it ("%d still prints raw key bytes: it needs
	// fmt.Formatter, not Stringer"). The global constraint does not exempt a
	// verb, so neither does this type.
	rendered := map[string]string{
		"%d": fmt.Sprintf("%d", buf),
		"%x": fmt.Sprintf("%x", buf),
		"%X": fmt.Sprintf("%X", buf),
		"%b": fmt.Sprintf("%b", buf),
		"%o": fmt.Sprintf("%o", buf),
		"%c": fmt.Sprintf("%c", buf),
		"%U": fmt.Sprintf("%U", buf),
	}

	// fmt handles %T and %p before custom methods. The resulting redaction
	// limitations are documented on Buf; these cases exercise its Formatter.

	for verb, got := range rendered {
		if got != redactedRendering {
			require.Fail(t, "assertion failed", "%s rendered %q, want %q", verb, got, redactedRendering)
		}
	}
}

func TestNewReturnsAZeroedBufferOfTheRequestedLength(t *testing.T) {
	t.Parallel()

	buf := secretbuf.New(32)
	if got := buf.Len(); got != 32 {
		require.FailNow(t, "assertion failed", "Len() = %d, want 32", got)
	}

	// New's whole use is "give me a buffer to fill in place": a caller reads
	// randomness or a derived key straight into Bytes(), so the slice must
	// have that length already rather than a capacity to append into.
	if got := len(buf.Bytes()); got != 32 {
		require.FailNow(t, "assertion failed", "len(Bytes()) = %d, want 32", got)
	}

	for i, b := range buf.Bytes() {
		if b != 0 {
			require.FailNow(t, "assertion failed", "byte %d = %d, want a zeroed buffer", i, b)
		}
	}
}

func TestWrapAliasesTheCallersSliceSoZeroReachesIt(t *testing.T) {
	t.Parallel()

	// Wrap takes ownership, which is only meaningful if Zero reaches the
	// caller's own array: a Wrap that copied would leave the original secret
	// live in the heap after the caller believed it had zeroized it.
	original := []byte{1, 2, 3, 4}
	secretbuf.Wrap(original).Zero()

	for i, b := range original {
		if b != 0 {
			require.Fail(
				t,
				"assertion failed",
				"caller's byte %d = %d after Zero; Wrap copied instead of taking ownership",
				i,
				b,
			)
		}
	}
}

func TestNilBufIsInert(t *testing.T) {
	t.Parallel()

	// A nil *Buf turns up wherever a secret is optional -- an unsealed value
	// on an error path, a field never populated. Panicking there would turn a
	// missing secret into a crash inside a defer, which is how a zeroization
	// defer stops running for every other secret in the same function.
	var buf *secretbuf.Buf

	buf.Zero()

	if got := buf.Len(); got != 0 {
		require.Fail(t, "assertion failed", "Len() = %d on a nil Buf, want 0", got)
	}

	if got := buf.Bytes(); got != nil {
		require.Fail(t, "assertion failed", "Bytes() = %v on a nil Buf, want nil", got)
	}

	// fmt catches the nil dereference a value-receiver method would make and
	// prints <nil>. Asserting it here because the alternative -- a panic
	// inside a log call -- would take down the caller rather than the log
	// line, and that is a failure mode worth pinning.
	if got := fmt.Sprintf("%v", buf); got != "<nil>" {
		require.Fail(t, "assertion failed", "%%v on a nil Buf = %q, want \"<nil>\"", got)
	}
}

func TestStringerAndGoStringerRedactForNonFmtConsumers(t *testing.T) {
	t.Parallel()

	// fmt consults Formatter before Stringer and GoStringer, so nothing in
	// the tests ABOVE reaches these two any more -- measured: with Format in
	// place, removing GoString reddened nothing until this test existed. They
	// exist for the consumers that ask for the interface directly -- zerolog's
	// Stringer field, a text/template, an explicit call -- so this test
	// exercises them through the interfaces rather than through fmt, and is
	// now the only coverage either method has.
	buf := secretbuf.Wrap([]byte{0xde, 0xad, 0xbe, 0xef})

	var stringer fmt.Stringer = buf
	if got := stringer.String(); got != redactedRendering {
		require.Fail(t, "assertion failed", "String() = %q, want %q", got, redactedRendering)
	}

	var goStringer fmt.GoStringer = buf
	if got := goStringer.GoString(); got != redactedRendering {
		require.Fail(t, "assertion failed", "GoString() = %q, want %q", got, redactedRendering)
	}
}
