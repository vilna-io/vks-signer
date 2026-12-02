package caip

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidChainID indicates that a chain identifier doesn't conform to CAIP-2.
	ErrInvalidChainID = errors.New("invalid chain id")

	// ErrInvalidChainNamespace indicates an invalid namespace component.
	ErrInvalidChainNamespace = errors.New("invalid chain namespace")

	// ErrInvalidChainReference indicates an invalid reference component.
	ErrInvalidChainReference = errors.New("invalid chain reference")
)

// ChainID represents a blockchain identifier according to CAIP-2 specification.
//
// A chain ID uniquely identifies a blockchain within a namespace.
// Format: "{namespace}:{reference}"
//
// Examples:
//   - "eip155:1" - Ethereum mainnet
//   - "eip155:137" - Polygon
//   - "cosmos:cosmoshub-4" - Cosmos Hub
//   - "bip122:000000000019d6689c085ae165831e93" - Bitcoin mainnet
type ChainID struct {
	// Namespace identifies the class of blockchain (e.g., "eip155" for EVM chains)
	// Pattern: [-a-z0-9]{3,8}
	Namespace string `json:"namespace"`

	// Reference is the unique identifier within the namespace
	// Pattern: [-_a-zA-Z0-9]{1,32}
	Reference string `json:"reference"`
}

// NewChainID creates a ChainID from namespace and reference components.
//
// Both components are validated according to CAIP-2 specification:
//   - namespace: [-a-z0-9]{3,8}
//   - reference: [-_a-zA-Z0-9]{1,32}
//
// Returns an error if validation fails.
func NewChainID(namespace, reference string) (ChainID, error) {
	chainID := ChainID{
		Namespace: namespace,
		Reference: reference,
	}

	err := chainID.Validate()
	if err != nil {
		return ChainID{}, err
	}

	return chainID, nil
}

// ParseChainID parses a CAIP-2 chain identifier string.
//
// The input must have the format "{namespace}:{reference}".
// Returns an error if the format is invalid or components don't meet CAIP-2 requirements.
//
// Example:
//
//	chain, err := ParseChainID("eip155:1")
//	if err != nil {
//	    // handle error
//	}
//	fmt.Println(chain.Namespace) // "eip155"
//	fmt.Println(chain.Reference) // "1"
func ParseChainID(s string) (ChainID, error) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return ChainID{}, fmt.Errorf("%w: expected format 'namespace:reference', got '%s'", ErrInvalidChainID, s)
	}

	return NewChainID(parts[0], parts[1])
}

// Validate checks if the ChainID conforms to CAIP-2 specification.
//
// Returns nil if valid, otherwise returns an error describing the validation failure.
func (c ChainID) Validate() error {
	if !regexChainNamespace.MatchString(c.Namespace) {
		return fmt.Errorf("%w: '%s' must match pattern [-a-z0-9]{3,8}", ErrInvalidChainNamespace, c.Namespace)
	}
	if !regexChainReference.MatchString(c.Reference) {
		return fmt.Errorf("%w: '%s' must match pattern [-_a-zA-Z0-9]{1,32}", ErrInvalidChainReference, c.Reference)
	}

	return nil
}

// String returns the CAIP-2 string representation of the chain ID.
func (c ChainID) String() string {
	return c.Namespace + ":" + c.Reference
}
