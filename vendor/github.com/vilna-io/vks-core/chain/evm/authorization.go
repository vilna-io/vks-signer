package evm

import (
	"fmt"
	"math"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
	"github.com/vilna-io/vks-core/chain"
)

// EIP-7702 revocation authorizes the zero address. The delegate being revoked
// is not carried in the payload.
const zeroAddress = "0x0000000000000000000000000000000000000000"

// maxCanonicalValue bounds this family's uint64 fields, not string amounts.
// The codec supports full uint64 values and JSON uses exact decimal strings;
// the stricter policy keeps accepted values representable as int64.
// This also excludes EIP-7702's invalid authorization nonce, math.MaxUint64.
const maxCanonicalValue uint64 = math.MaxInt64

// checkCanonicalValue refuses value if it does not fit this family's own
// canonical int64 -- see maxCanonicalValue. field names the wire or params
// field in the refusal, the way every other refusal in this file already
// does.
func checkCanonicalValue(value uint64, field string) error {
	if value > maxCanonicalValue {
		return fmt.Errorf("%w: %s %d exceeds the canonical int64 range", chain.ErrIntentInvalid, field, value)
	}

	return nil
}

// checkAuthorizationNonce refuses an authorization tuple nonce that does
// not fit the canonical int64 range (checkCanonicalValue) -- a bound EIP-7702's
// own invalid nonce, 2^64-1, already falls outside of: a node does not
// reject the transaction carrying that nonce -- go-ethereum's
// core/state_transition.go skips the tuple with ErrAuthorizationNonceOverflow
// and executes everything else -- so a revocation built on it leaves the
// delegate installed, and a first-use envelope runs with no authorization at
// all, neither failure visible from the receipt.
// It is called at every ingress that produces or accepts a tuple's nonce
// and has only the nonce to look at: NewIntent's own params door
// (checkParamsShape, params.go) for a revocation's account nonce and a
// sponsored payment's installation hint, and DecodeIntent's mirror of both
// (intent.go). checkAuthorizationTuple is the same rule where a whole tuple
// is in hand.
func checkAuthorizationNonce(nonce uint64) error {
	return checkCanonicalValue(nonce, "authorization nonce")
}

// checkAuthorizationTuple requires a recovery parity of 0 or 1 and a nonce
// within the canonical int64 range. Both decoding and envelope validation
// enforce this rule so alternate construction paths cannot bypass it.
//
// y_parity arrives as a uint64 because one of the two callers reads it off
// the wire before it can be narrowed -- a value of 2 is exactly what this
// function exists to refuse, and uint8 would have already lost the ones
// above 255.
func checkAuthorizationTuple(yParity, nonce uint64) error {
	if yParity > 1 {
		return fmt.Errorf("%w: authorization.y_parity must be 0 or 1, got %d", chain.ErrIntentInvalid, yParity)
	}

	return checkAuthorizationNonce(nonce)
}

// AuthorizationTuple holds the EIP-7702 signed fields and their signature.
// SigHash uses ChainID, Delegate and Nonce; Authority recovers the signer.
// R and S use fixed-width, 32-byte scalar encodings.
// View renders decimal and hex strings; EncodeIngredient provides the
// canonical binary representation.
type AuthorizationTuple struct {
	ChainID  uint64
	Delegate string // "0x" + 40 hex; the zero address for a revocation
	Nonce    uint64
	YParity  uint8
	R        [32]byte
	S        [32]byte
}

// SigHash returns keccak256(0x05 || rlp[chain_id, address, nonce]) through
// go-ethereum's EIP-7702 implementation. Signature fields are excluded.
func (t AuthorizationTuple) SigHash() [32]byte {
	auth := t.setCodeAuthorization()

	return auth.SigHash()
}

// Authority recovers the account that signed t's SigHash: go-ethereum's own
// SetCodeAuthorization.Authority, which checks the signature's low-s
// canonical form before recovering (crypto.ValidateSignatureValues) --
// the same discipline Assemble's own attachSignature already holds for an
// EIP-1559 transaction's signature (assemble.go).
func (t AuthorizationTuple) Authority() (string, error) {
	auth := t.setCodeAuthorization()

	addr, err := auth.Authority()
	if err != nil {
		return "", fmt.Errorf("recovering the authorization tuple's authority: %w", err)
	}

	return addr.Hex(), nil
}

// setCodeAuthorization uses go-ethereum's EIP-7702 hashing and recovery
// representation rather than maintaining a second RLP implementation.
func (t AuthorizationTuple) setCodeAuthorization() types.SetCodeAuthorization {
	return types.SetCodeAuthorization{
		ChainID: *uint256.NewInt(t.ChainID),
		Address: common.HexToAddress(t.Delegate),
		Nonce:   t.Nonce,
		V:       t.YParity,
		R:       *new(uint256.Int).SetBytes(t.R[:]),
		S:       *new(uint256.Int).SetBytes(t.S[:]),
	}
}
