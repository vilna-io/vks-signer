// Package canonical implements the one serialization rule every VKS security
// artifact hashes through. Two implementations of it would diverge silently and
// break SEC-03; there is exactly one, and it lives here.
package canonical

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// Domain separates the hash of one kind of security artifact from every
// other kind, so a signature or attestation over one cannot be replayed as
// if it were over another. See domains.go for the full list.
type Domain string

type Encoder struct {
	buf    []byte
	fields uint64
}

func New() *Encoder { return &Encoder{buf: nil, fields: 0} }

func (e *Encoder) Bytes(v []byte) *Encoder {
	e.buf = binary.AppendUvarint(e.buf, uint64(len(v)))
	e.buf = append(e.buf, v...)
	e.fields++

	return e
}

func (e *Encoder) String(v string) *Encoder { return e.Bytes([]byte(v)) }

func (e *Encoder) Uint64(v uint64) *Encoder {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)

	return e.Bytes(b[:])
}

// Int64 encodes as the two's-complement bit pattern, so negative values round-
// trip. VKS timestamps are non-negative, but the rule must not depend on that.
func (e *Encoder) Int64(v int64) *Encoder { return e.Uint64(uint64(v)) }

// Nested embeds an already-canonical artifact as a single field.
func (e *Encoder) Nested(canonicalBytes []byte) *Encoder { return e.Bytes(canonicalBytes) }

// Repeated embeds a list as a single field whose value is
// uvarint(count) || concat(length-prefixed elements). The caller is responsible
// for canonical ordering; the encoding is order-sensitive by design.
func (e *Encoder) Repeated(n int, fn func(i int, sub *Encoder)) *Encoder {
	sub := &Encoder{buf: binary.AppendUvarint(nil, uint64(n)), fields: 0}
	for i := range n {
		fn(i, sub)
	}

	return e.Bytes(sub.buf)
}

func (e *Encoder) Finish() []byte {
	out := binary.AppendUvarint(nil, e.fields)

	return append(out, e.buf...)
}

func Hash(d Domain, canonicalBytes []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(d))
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(canonicalBytes)

	var out [32]byte
	copy(out[:], h.Sum(nil))

	return out
}

func HashString(d Domain, canonicalBytes []byte) string {
	sum := Hash(d, canonicalBytes)

	return "sha256:" + hex.EncodeToString(sum[:])
}
