package tron

import (
	"encoding/hex"
	"fmt"

	stdtron "github.com/vilna-io/cryptostd/tron"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// DeriveAddress returns the Base58Check address for the account's 65-byte
// uncompressed SEC1 secp256k1 public key.
//
// There is no format parameter: the account carries its format (design
// D12), and one account has one address. The format gate below is what
// keeps an EVM or Bitcoin account from deriving a Tron address by accident;
// the suite-vs-format and key checks are chain.ValidateAccount's, the
// seam's shared version of what this package used to police against
// SuiteFor -- a Schnorr-suite account shares this curve with the ECDSA
// suite Tron needs, and only the exact suite comparison refuses it.
func DeriveAddress(acc chain.Account) (string, error) {
	if acc.Format != protocol.AddressFormatTron {
		return "", fmt.Errorf("%w: format %q derives no Tron address",
			chain.ErrUnsupportedAddressFormat, acc.Format)
	}

	err := chain.ValidateAccount(acc)
	if err != nil {
		return "", fmt.Errorf("validating the account: %w", err)
	}

	return fromSEC1(acc.PublicKey)
}

// Require uncompressed SEC1 keys even if a caller bypasses ValidateAccount;
// the underlying address decoder also accepts compressed keys.
const (
	sec1UncompressedLen    = 65
	sec1UncompressedPrefix = 0x04
)

// derive turns a 65-byte uncompressed SEC1 secp256k1 public key into the
// address value both encodings below read from. The key is validated by
// the caller (chain.ValidateAccount, on every path in); the Keccak-256, the
// 0x41 prefix and the Base58Check checksum are cryptostd's.
func derive(pub []byte) (stdtron.Address, error) {
	if len(pub) != sec1UncompressedLen || pub[0] != sec1UncompressedPrefix {
		return stdtron.Address{}, fmt.Errorf(
			"%w: want a 65-byte uncompressed SEC1 key with the 0x04 prefix, got %d byte(s)",
			chain.ErrPublicKeyMalformed, len(pub))
	}

	addr, err := stdtron.FromPublicKey(hex.EncodeToString(pub))
	if err != nil {
		return stdtron.Address{}, fmt.Errorf("%w: %w", chain.ErrPublicKeyMalformed, err)
	}

	return addr, nil
}

// fromSEC1 derives the Base58Check address from a 65-byte uncompressed SEC1
// secp256k1 public key.
func fromSEC1(pub []byte) (string, error) {
	addr, err := derive(pub)
	if err != nil {
		return "", err
	}

	return addr.String(), nil
}

// rawAddress derives the 21 raw address bytes: the 0x41 prefix and the 20
// Keccak-256 bytes. rebuildTransaction takes this form directly -- raw_data's
// owner_address is a bytes field, and encoding the address to Base58Check
// only to parse it straight back would spend a round trip confirming a
// construction that cannot disagree with itself.
func rawAddress(pub []byte) ([]byte, error) {
	addr, err := derive(pub)
	if err != nil {
		return nil, err
	}

	return addr.Bytes(), nil
}

// AddressBytes decodes a Base58Check address to its 21-byte form: the 0x41
// prefix and a 20-byte payload. Invalid checksums, prefixes, and lengths are
// reported as chain.ErrRecipientInvalid.
func AddressBytes(addr string) ([]byte, error) {
	parsed, err := stdtron.Parse(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", chain.ErrRecipientInvalid, err)
	}

	return parsed.Bytes(), nil
}
