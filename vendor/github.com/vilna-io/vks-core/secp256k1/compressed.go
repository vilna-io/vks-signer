package secp256k1

import (
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// CompressedPublicKeySize is the length of a SEC1 compressed point: a parity
// prefix followed by the 32-byte x coordinate.
const CompressedPublicKeySize = 1 + componentSize

// SEC1's tags for a compressed point with even and odd y.
const (
	compressedEvenPrefix = 0x02
	compressedOddPrefix  = 0x03
)

// ValidateCompressedPoint reports whether b is a point on secp256k1 in SEC1
// compressed form: 33 bytes, prefix 0x02 or 0x03, x below the field prime and
// x³+7 a square. It is for per-participant public shares; account public keys
// keep the single uncompressed encoding ValidatePublicKey accepts.
//
// The parser also takes the uncompressed and hybrid 65-byte forms. The
// length check is what keeps them out: a share has one encoding, and it is
// this one. The prefix check is a guard the parser already covers, since it
// refuses a 33-byte input whose prefix is not 0x02 or 0x03; it is kept so the
// refusal names the prefix.
func ValidateCompressedPoint(b []byte) error {
	if len(b) != CompressedPublicKeySize {
		return fmt.Errorf("%w: point has length %d, want %d (SEC1 compressed)",
			ErrKeyMalformed, len(b), CompressedPublicKeySize)
	}

	if b[0] != compressedEvenPrefix && b[0] != compressedOddPrefix {
		return fmt.Errorf("%w: point has prefix 0x%02x, want 0x%02x or 0x%02x (SEC1 compressed)",
			ErrKeyMalformed, b[0], compressedEvenPrefix, compressedOddPrefix)
	}

	// The parser refuses an x at or above the field prime and an x for which
	// x³+7 has no square root, that is every x not on the curve.
	_, err := secp256k1.ParsePubKey(b)
	if err != nil {
		return fmt.Errorf("%w: parsing the point: %w", ErrKeyMalformed, err)
	}

	return nil
}
