package secret

import (
	"fmt"
	"io"
	"log/slog"
)

// Redacted is the text a [Value] prints as, whichever way it is printed.
const Redacted = "[REDACTED]"

// Value is a string that must never be printed: a key, a token, or a URL that
// can carry a credential. fmt prints it as [Redacted] under every verb and
// flag, %v, %+v and %#v included, also as a field of a struct that is printed
// whole. The exceptions are %p and %w, which fmt handles before it consults any
// method or as a bad verb; go vet rejects both for a string. encoding/json,
// every encoder that honours [encoding.TextMarshaler], and log/slog write
// [Redacted] too.
//
// That holds when a Value is printed itself or sits in an exported field. fmt
// cannot call a method on an unexported field and prints its raw value, so do
// not keep a Value in one.
//
// Its kind is string, so a Value can be set from an environment variable or
// decoded from JSON like any string; decoding does not redact. Code that
// needs the content calls [Value.Reveal] at the one place it is used, and
// that call, or an explicit string(v) conversion, is the only way out.
//
// A Value used as a map key is the exception: encoding/json writes the keys of
// a string-kinded map directly, without consulting the marshalers, so do not
// key a map by Value.
//
// Never pass a Value to a database driver or an encoder as data: the
// redacting marshalers would write [Redacted] in place of the secret. Reveal
// it at the call.
type Value string

// Reveal returns the secret itself. It is the explicit way out of the type;
// grep for it to audit every place a secret is read.
func (v Value) Reveal() string { return string(v) }

// String returns [Redacted].
func (Value) String() string { return Redacted }

// GoString returns [Redacted], so %#v prints no value either.
func (Value) GoString() string { return Redacted }

// Format writes [Redacted] for every verb. fmt consults a [fmt.Formatter]
// before anything else, and without one a verb that does not apply to
// strings, such as %d, would print the raw value inside its %!d(...)
// complaint.
func (Value) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, Redacted) }

// MarshalText returns [Redacted], so encoders that go through
// [encoding.TextMarshaler] write no value.
func (Value) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// MarshalJSON returns the JSON string "[REDACTED]".
func (Value) MarshalJSON() ([]byte, error) { return []byte(`"` + Redacted + `"`), nil }

// LogValue returns [Redacted], so log/slog writes no value even for a handler
// that would otherwise format the underlying string.
func (Value) LogValue() slog.Value { return slog.StringValue(Redacted) }
