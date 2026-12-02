package caip

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidAccountID indicates that an account identifier doesn't conform to CAIP-10.
	ErrInvalidAccountID = errors.New("invalid account id")

	// ErrInvalidAccountAddress indicates an invalid address component.
	ErrInvalidAccountAddress = errors.New("invalid account address")
)

// AccountID represents a blockchain account identifier according to CAIP-10 specification.
//
// An account ID uniquely identifies an account on a specific blockchain.
// Format: "{chain_id}:{account_address}"
//
// Examples:
//   - "eip155:1:0xab5801a7d398351b8be11c439e05c5b3259aec9b" - Ethereum mainnet account
//   - "cosmos:cosmoshub-4:cosmos1t2uflqwqe0fsj0shcfkrvpukewcw40yjj6hdc0" - Cosmos Hub account
//   - "polkadot:b0a8d493285c2df73290dfb7e61f870f:5hmuyxw9xdgbpptgypokw4thfyoe3ryenebr381z9iaegmfy" - Polkadot account
type AccountID struct {
	// ChainID identifies the blockchain where the account exists
	ChainID ChainID `json:"chain_id"`

	// Address is the account address in the format specific to the blockchain
	// Pattern: [-.%a-zA-Z0-9]{1,128}
	Address string `json:"address"`
}

// NewAccountID creates an AccountID from a ChainID and an account address.
//
// The address is validated according to CAIP-10 specification:
//   - Must match pattern: [-.%a-zA-Z0-9]{1,128}
//   - Maximum length: 128 characters
//
// Note: This does NOT perform blockchain-specific address validation.
// It only ensures the address conforms to CAIP-10 character requirements.
//
// Returns an error if validation fails.
func NewAccountID(chainID ChainID, address string) (AccountID, error) {
	accountID := AccountID{
		ChainID: chainID,
		Address: address,
	}

	err := accountID.Validate()
	if err != nil {
		return AccountID{}, err
	}

	return accountID, nil
}

// ParseAccountID parses a CAIP-10 account identifier string.
//
// The input must have the format "{namespace}:{reference}:{account_address}".
// Returns an error if the format is invalid or components don't meet CAIP-10 requirements.
//
// Example:
//
//	account, err := ParseAccountID("eip155:1:0xab5801a7d398351b8be11c439e05c5b3259aec9b")
//	if err != nil {
//	    // handle error
//	}
//	fmt.Println(account.ChainID.Namespace) // "eip155"
//	fmt.Println(account.ChainID.Reference) // "1"
//	fmt.Println(account.Address)           // "0xab5801a7d398351b8be11c439e05c5b3259aec9b"
func ParseAccountID(s string) (AccountID, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 {
		return AccountID{}, fmt.Errorf(
			"%w: expected format 'namespace:reference:address', got '%s'",
			ErrInvalidAccountID,
			s,
		)
	}

	chainID, err := NewChainID(parts[0], parts[1])
	if err != nil {
		return AccountID{}, fmt.Errorf("%w: %w", ErrInvalidAccountID, err)
	}

	return NewAccountID(chainID, parts[2])
}

// Validate checks if the AccountID conforms to CAIP-10 specification.
//
// This includes:
//   - Valid ChainID according to CAIP-2
//   - Valid address format (pattern and length)
//
// Returns nil if valid, otherwise returns an error describing the validation failure.
func (a AccountID) Validate() error {
	err := a.ChainID.Validate()
	if err != nil {
		return err
	}

	if !regexAccountAddress.MatchString(a.Address) {
		return fmt.Errorf("%w: '%s' must match pattern [-.%%a-zA-Z0-9]{1,128}", ErrInvalidAccountAddress, a.Address)
	}

	return nil
}

// String returns the CAIP-10 string representation of the account ID.
func (a AccountID) String() string {
	return a.ChainID.String() + ":" + a.Address
}

// Chain returns the chain identifier part of the account.
// This is a convenience method equivalent to accessing the ChainID field.
func (a AccountID) Chain() ChainID {
	return a.ChainID
}
