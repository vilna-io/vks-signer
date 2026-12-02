package evm

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"golang.org/x/crypto/sha3"
)

type Address [20]byte

var (
	ErrInvalidAddress   = errors.New("invalid address")
	ErrInvalidPublicKey = errors.New("invalid public key")
)

// Parse parses an EVM hex address string (0x + 40 hex chars) and validates it,
// including the EIP-55 checksum when the input is mixed-case.
func Parse(s string) (Address, error) {
	digits := trimHexPrefix(s)
	if len(digits) != 40 {
		return Address{}, ErrInvalidAddress
	}

	b, err := hex.DecodeString(digits)
	if err != nil {
		return Address{}, ErrInvalidAddress
	}

	var addr Address
	copy(addr[:], b)

	// EIP-55: a mixed-case address encodes its checksum in the letter case.
	// All-lowercase and all-uppercase input carries no checksum and is taken as is.
	if isMixedCase(digits) && digits != addr.checksumHex() {
		return Address{}, ErrInvalidAddress
	}

	return addr, nil
}

// ParseAnyCase parses an address without treating letter case as a checksum.
// It validates the same hex syntax and length as Parse. Use it for inputs whose
// casing is unrestricted; String renders the result with an EIP-55 checksum.
// Use Parse when the input's mixed-case checksum must be verified.
func ParseAnyCase(s string) (Address, error) {
	return Parse(strings.ToLower(s))
}

func isMixedCase(s string) bool {
	return s != strings.ToLower(s) && s != strings.ToUpper(s)
}

// UnsafeFromHex parses without validation (trusted input only). Malformed
// input is decoded as far as it goes: an odd-length string gets a leading
// zero, a longer value keeps its last 20 bytes, a shorter one is left-padded.
func UnsafeFromHex(s string) Address {
	digits := trimHexPrefix(s)
	if len(digits)%2 == 1 {
		digits = "0" + digits
	}

	b, _ := hex.DecodeString(digits)
	if len(b) > 20 {
		b = b[len(b)-20:]
	}

	var a Address
	copy(a[20-len(b):], b)

	return a
}

// FromBytes validates length == 20.
func FromBytes(b []byte) (Address, error) {
	if len(b) != 20 {
		return Address{}, ErrInvalidAddress
	}
	var a Address
	copy(a[:], b)

	return a, nil
}

// UnsafeFromBytes does not validate length; it panics if len(b) < 20.
func UnsafeFromBytes(b []byte) Address {
	var a Address
	copy(a[:], b[:20])

	return a
}

// Bytes returns a copy of address bytes.
func (a Address) Bytes() []byte {
	out := make([]byte, 20)
	copy(out, a[:])

	return out
}

// String returns the canonical checksummed hex string (EIP-55).
func (a Address) String() string {
	return "0x" + a.checksumHex()
}

// ToHex is an alias for String().
func (a Address) ToHex() string {
	return a.String()
}

// checksumHex returns the 40 hex digits with EIP-55 letter case and no prefix.
func (a Address) checksumHex() string {
	digits := []byte(hex.EncodeToString(a[:]))
	hash := keccak256(digits)

	for i, digit := range digits {
		if digit < 'a' {
			continue // digit, no case
		}

		nibble := hash[i/2]
		if i%2 == 0 {
			nibble >>= 4
		}

		if nibble&0xf > 7 {
			digits[i] = digit - ('a' - 'A')
		}
	}

	return string(digits)
}

// FromPublicKey derives an EVM address from a hex-encoded secp256k1 public key.
// Accepts compressed (33 bytes) or uncompressed (65 bytes), with or without "0x" prefix.
func FromPublicKey(hexPubKey string) (Address, error) {
	b, err := decodeHexKey(hexPubKey)
	if err != nil {
		return Address{}, err
	}

	pub, err := btcec.ParsePubKey(b)
	if err != nil {
		return Address{}, ErrInvalidPublicKey
	}

	// Yellow paper: the address is the last 20 bytes of Keccak256 over the
	// 64-byte uncompressed point, without the 0x04 prefix.
	hash := keccak256(pub.SerializeUncompressed()[1:])

	return UnsafeFromBytes(hash[12:]), nil
}

func decodeHexKey(rawHexKey string) ([]byte, error) {
	hexKey := strings.TrimPrefix(rawHexKey, "0x")

	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	return b, nil
}

func trimHexPrefix(s string) string {
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return s[2:]
	}

	return s
}

func keccak256(b []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(b)

	return h.Sum(nil)
}
