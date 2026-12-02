package canonical

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// uint64FieldLen is the fixed wire width of a Uint64/Int64 field: eight
// big-endian bytes, as Encoder.Uint64 writes them.
const uint64FieldLen = 8

// ErrMalformed is the class every decode refusal in this package carries: a
// length prefix promising more bytes than remain, a truncated or non-minimal
// uvarint, a malformed field count, an unread or over-read field. There is
// one sentinel rather than several because there is one thing a caller can
// do about any of them -- the bytes are not a canonical artifact -- and the
// specific reason stays in the message and in the wrapped cause.
var ErrMalformed = errors.New("canonical encoding is malformed")

// Decoder reverses Encoder. It exists here rather than in each caller because
// a second, hand-rolled uvarint parser elsewhere would be exactly the
// silently diverging pair this package was created to prevent.
//
// Reads are positional and typed: the caller knows the field order because
// the code that wrote it is the code that reads it. There is no
// self-description in the format and none is added — an artifact whose
// field order is in doubt is an artifact whose hash is in doubt.
//
// Input arrives from an untrusted hub, so no method here panics: every
// malformed shape — a length prefix promising more bytes than remain, a
// truncated uvarint, a malformed field count, an unread or over-read field —
// returns an error wrapping ErrMalformed instead.
type Decoder struct {
	buf    []byte
	fields uint64
	read   uint64
}

// NewDecoder reads the field_count prefix and returns a Decoder positioned
// at the first field.
func NewDecoder(canonicalBytes []byte) (*Decoder, error) {
	fields, consumed, err := readUvarint(canonicalBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: reading field count: %w", ErrMalformed, err)
	}

	return &Decoder{buf: canonicalBytes[consumed:], fields: fields, read: 0}, nil
}

// Bytes reads the next field as raw bytes.
func (d *Decoder) Bytes() ([]byte, error) {
	return d.next()
}

// String reads the next field as a string.
func (d *Decoder) String() (string, error) {
	v, err := d.next()
	if err != nil {
		return "", err
	}

	return string(v), nil
}

// Uint64 reads the next field as a big-endian uint64.
func (d *Decoder) Uint64() (uint64, error) {
	v, err := d.next()
	if err != nil {
		return 0, err
	}

	if len(v) != uint64FieldLen {
		return 0, fmt.Errorf(
			"%w: uint64 field has length %d, want %d", ErrMalformed, len(v), uint64FieldLen)
	}

	return binary.BigEndian.Uint64(v), nil
}

// Int64 reads the next field as the two's-complement bit pattern Encoder.Int64
// wrote. It consumes one field, the same as Uint64.
func (d *Decoder) Int64() (int64, error) {
	v, err := d.Uint64()
	if err != nil {
		return 0, err
	}

	return int64(v), nil
}

// Nested reads the next field as the raw bytes of an embedded canonical
// artifact. The caller passes them to its own NewDecoder.
func (d *Decoder) Nested() ([]byte, error) {
	return d.next()
}

// Repeated reads the next field as a list: uvarint(count) followed by that
// many length-prefixed elements. It returns the raw bytes of each element in
// order and errors if any bytes remain after the declared count is read —
// the same trailing-bytes discipline Finish applies at the top level.
func (d *Decoder) Repeated() ([][]byte, error) {
	raw, err := d.next()
	if err != nil {
		return nil, err
	}

	count, countLen, err := readUvarint(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: reading repeated field count: %w", ErrMalformed, err)
	}

	remaining := raw[countLen:]
	elems := make([][]byte, 0, min(count, uint64(len(remaining))))

	for i := range count {
		var (
			value    []byte
			consumed int
		)

		value, consumed, err = readField(remaining)
		if err != nil {
			return nil, fmt.Errorf("%w: reading repeated element %d: %w", ErrMalformed, i, err)
		}

		elems = append(elems, value)
		remaining = remaining[consumed:]
	}

	if len(remaining) != 0 {
		return nil, fmt.Errorf(
			"%w: %d trailing bytes in repeated field after %d elements", ErrMalformed, len(remaining), count)
	}

	return elems, nil
}

// Finish errors unless every declared field was read and no bytes remain.
// Trailing bytes mean the input was not produced by this encoder, and a
// caller that stopped early misread the artifact.
func (d *Decoder) Finish() error {
	if d.read != d.fields {
		return fmt.Errorf(
			"%w: declared %d fields but only %d were read", ErrMalformed, d.fields, d.read)
	}

	if len(d.buf) != 0 {
		return fmt.Errorf("%w: %d trailing bytes after the last field", ErrMalformed, len(d.buf))
	}

	return nil
}

// next returns the raw bytes of the next positional field, advancing past it.
func (d *Decoder) next() ([]byte, error) {
	if d.read >= d.fields {
		return nil, fmt.Errorf(
			"%w: read past the declared field count %d", ErrMalformed, d.fields)
	}

	value, consumed, err := readField(d.buf)
	if err != nil {
		return nil, fmt.Errorf("%w: reading field %d: %w", ErrMalformed, d.read, err)
	}

	d.buf = d.buf[consumed:]
	d.read++

	return value, nil
}

// readUvarint decodes a uvarint from the start of buf and returns the value
// together with the number of bytes it consumed. It never panics: a buffer
// too short to hold a complete uvarint, or one that overflows 64 bits, is an
// error.
//
// binary.Uvarint accepts redundant continuation bytes — 0x82 0x00 decodes to
// the same value 2 as the minimal 0x02, but is a different byte string. That
// would give one field list many valid byte encodings, breaking the
// one-artifact-one-hash contract this package exists to provide (SEC-03,
// SEC-12), so an encoding that is not the shortest possible for its value is
// rejected too.
func readUvarint(buf []byte) (uint64, int, error) {
	value, consumed := binary.Uvarint(buf)
	if consumed <= 0 {
		return 0, 0, fmt.Errorf("%w: malformed uvarint prefix", ErrMalformed)
	}

	if consumed != len(binary.AppendUvarint(nil, value)) {
		return 0, 0, fmt.Errorf("%w: non-minimal uvarint prefix", ErrMalformed)
	}

	return value, consumed, nil
}

// readField decodes one length-prefixed field from the start of buf and
// returns its value together with the total number of bytes consumed
// (the length prefix plus the payload). It never panics and never returns a
// short slice: a length prefix promising more bytes than buf holds is an
// error.
func readField(buf []byte) ([]byte, int, error) {
	length, prefixLen, err := readUvarint(buf)
	if err != nil {
		return nil, 0, err
	}

	if length > uint64(len(buf)-prefixLen) {
		return nil, 0, fmt.Errorf(
			"%w: field length %d exceeds %d remaining bytes", ErrMalformed, length, len(buf)-prefixLen)
	}

	consumed := prefixLen + int(length)

	return buf[prefixLen:consumed], consumed, nil
}
