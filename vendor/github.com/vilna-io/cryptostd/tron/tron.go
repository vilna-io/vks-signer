package tron

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/base58"
	"golang.org/x/crypto/sha3"
)

type Address [21]byte

const (
	AddressLength       = 21
	AddressChecksumSize = 4
	TronMainnetPrefix   = 0x41
)

var (
	ErrInvalidAddress   = errors.New("invalid address")
	ErrInvalidPublicKey = errors.New("invalid public key")
)

// Parse parses a Base58Check Tron address and validates checksum, length and prefix.
func Parse(s string) (Address, error) {
	payload, err := decodeCheck(s)
	if err != nil || len(payload) != AddressLength {
		return Address{}, ErrInvalidAddress
	}
	if payload[0] != TronMainnetPrefix {
		return Address{}, ErrInvalidAddress
	}
	var a Address
	copy(a[:], payload)

	return a, nil
}

// UnsafeParse parses without checksum validation; panics if decoded length < 21.
// NOTE: Use only with trusted sources.
func UnsafeParse(s string) Address {
	return UnsafeFromBytes(base58.Decode(s))
}

// FromBytes accepts 20 bytes (without prefix) or 21 bytes (with prefix).
// For 20 bytes it prepends the mainnet prefix 0x41.
// For 21 bytes it validates the prefix.
func FromBytes(b []byte) (Address, error) {
	var addr Address

	switch len(b) {
	case 20:
		addr[0] = TronMainnetPrefix
		copy(addr[1:], b)

		return addr, nil
	case 21:
		if b[0] != TronMainnetPrefix {
			return Address{}, ErrInvalidAddress
		}
		copy(addr[:], b)

		return addr, nil
	default:
		return Address{}, ErrInvalidAddress
	}
}

// UnsafeFromBytes does not validate anything; it panics if len(b) < 20.
// If len(b) == 20 it prepends 0x41. If len(b) >= 21 it copies first 21 bytes as-is.
func UnsafeFromBytes(b []byte) Address {
	var addr Address
	if len(b) < 20 {
		panic(ErrInvalidAddress)
	}
	if len(b) == 20 {
		addr[0] = TronMainnetPrefix
		copy(addr[1:], b)

		return addr
	}
	copy(addr[:], b[:21])

	return addr
}

// FromHex parses raw bytes hex (20 or 21). Accepts "0x" prefix or without.
func FromHex(str string) (Address, error) {
	str = strings.TrimPrefix(str, "0x") //nolint:revive // modifies-parameter:
	b, err := hex.DecodeString(str)
	if err != nil {
		return Address{}, ErrInvalidAddress
	}

	return FromBytes(b)
}

// UnsafeFromHex parses raw hex without validation; panics on decode issues or short length.
func UnsafeFromHex(str string) Address {
	str = strings.TrimPrefix(str, "0x") //nolint:revive // modifies-parameter:
	b, err := hex.DecodeString(str)
	if err != nil {
		panic(err)
	}

	return UnsafeFromBytes(b)
}

// Bytes returns a copy of address bytes (21 bytes: prefix + 20).
func (a Address) Bytes() []byte {
	out := make([]byte, 21)
	copy(out, a[:])

	return out
}

// String returns Base58Check representation.
func (a Address) String() string {
	return encodeCheck(a[:])
}

// ToBase58 is an alias for String().
func (a Address) ToBase58() string {
	return a.String()
}

// ToHex returns hex encoding of full 21 bytes (no 0x prefix).
func (a Address) ToHex() string {
	return hex.EncodeToString(a[:])
}

func encodeCheck(input []byte) string {
	hash := sha256.Sum256(input)
	hash = sha256.Sum256(hash[:])

	data := make([]byte, len(input)+AddressChecksumSize)
	copy(data, input)
	copy(data[len(input):], hash[:AddressChecksumSize])

	return base58.Encode(data)
}

func decodeCheck(input string) ([]byte, error) {
	data := base58.Decode(input)
	if len(data) < AddressChecksumSize {
		return nil, ErrInvalidAddress
	}

	payload := data[:len(data)-AddressChecksumSize]
	checksum := data[len(data)-AddressChecksumSize:]

	hash := sha256.Sum256(payload)
	hash = sha256.Sum256(hash[:])

	for i := range AddressChecksumSize {
		if checksum[i] != hash[i] {
			return nil, ErrInvalidAddress
		}
	}

	return payload, nil
}

// FromPublicKey derives a Tron address from a hex-encoded secp256k1 public key.
// Accepts compressed (33 bytes) or uncompressed (65 bytes), with or without "0x" prefix.
func FromPublicKey(hexPubKey string) (Address, error) {
	pub, err := parseSecp256k1Hex(hexPubKey)
	if err != nil {
		return Address{}, err
	}

	// Keccak256 of uncompressed public key (without 0x04 prefix).
	pubBytes := pub.SerializeUncompressed()[1:]
	hash := sha3.NewLegacyKeccak256()
	hash.Write(pubBytes)
	keccak := hash.Sum(nil)

	// Take last 20 bytes, prepend Tron prefix.
	var addr Address
	addr[0] = TronMainnetPrefix
	copy(addr[1:], keccak[12:])

	return addr, nil
}

func parseSecp256k1Hex(rawHexKey string) (*btcec.PublicKey, error) {
	hexKey := strings.TrimPrefix(rawHexKey, "0x")

	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	pub, err := btcec.ParsePubKey(b)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	return pub, nil
}
