// Package evm derives Ethereum Virtual Machine addresses from secp256k1
// public keys.
package evm

import (
	"encoding/hex"
	"errors"
	"fmt"

	stdevm "github.com/vilna-io/cryptostd/evm"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// DeriveAddress returns the EIP-55 checksummed address for the account's
// 65-byte uncompressed SEC1 secp256k1 public key.
//
// There is no format parameter: the account carries its format,
// and one account has one address. The format gate below is what keeps a
// Bitcoin or Tron account from deriving an EVM address by accident; the
// suite-vs-format and key checks are chain.ValidateAccount's, the seam's
// shared version of what this package used to police against SuiteFor -- a
// Schnorr-suite account shares this curve with the ECDSA suite EVM needs,
// and only the exact suite comparison refuses it.
func DeriveAddress(acc chain.Account) (string, error) {
	if acc.Format != protocol.AddressFormatEVM {
		return "", fmt.Errorf("%w: format %q derives no EVM address",
			chain.ErrUnsupportedAddressFormat, acc.Format)
	}

	err := chain.ValidateAccount(acc)
	if err != nil {
		return "", fmt.Errorf("validating the account: %w", err)
	}

	return fromSEC1(acc.PublicKey)
}

// fromSEC1 derives an EIP-55 address from a 65-byte uncompressed SEC1 key.
// Reject compressed keys here even if the caller bypasses ValidateAccount:
// the underlying address decoder accepts them.
func fromSEC1(pub []byte) (string, error) {
	if len(pub) != sec1UncompressedLen || pub[0] != sec1UncompressedPrefix {
		return "", fmt.Errorf("%w: want a 65-byte uncompressed SEC1 key with the 0x04 prefix, got %d byte(s)",
			chain.ErrPublicKeyMalformed, len(pub))
	}

	addr, err := stdevm.FromPublicKey(hex.EncodeToString(pub))
	if err != nil {
		return "", fmt.Errorf("%w: %w", chain.ErrPublicKeyMalformed, err)
	}

	return addr.String(), nil
}

// The SEC1 uncompressed form's length and prefix -- the shape fromSEC1
// checks before handing the key on.
const (
	sec1UncompressedLen    = 65
	sec1UncompressedPrefix = 0x04
)

// normalizeAddress validates addr as "0x" followed by 40 hex characters and
// returns its EIP-55 checksummed form. Every address comparison this
// package makes across a trust boundary -- a sponsored payment's
// installation delegate against the delegate table, a sponsor against the
// account's own address (prepare.go's finishSponsoredAction), a recovered
// signature's own authority against the account it must belong to
// (assemble.go's attachAuthorizationSignature) -- goes through this one
// function, so two spellings of the same address always compare equal and
// malformed input is rejected before comparison.
//
// ParseAnyCase owns the case-insensitive byte decode and canonical EIP-55
// rendering. The local shape gate remains the protocol boundary for the exact
// 0x-prefixed form accepted here.
func normalizeAddress(addr string) (string, error) {
	if !isHexAddress(addr) {
		return "", fmt.Errorf(`%w: got %q`, errMalformedAddress, addr)
	}

	parsed, err := stdevm.ParseAnyCase(addr)
	if err != nil {
		return "", fmt.Errorf(`%w: got %q`, errMalformedAddress, addr)
	}

	return parsed.String(), nil
}

// errMalformedAddress is normalizeAddress's own sentinel: every caller
// wraps it behind a seam-wide one (chain.ErrIntentInvalid,
// chain.ErrAssemblyFailed) with its own context, so this one exists to give
// err113 a static error to wrap rather than a dynamic string built fresh at
// the call site.
var errMalformedAddress = errors.New(`address must be "0x" followed by 40 hex characters`)
