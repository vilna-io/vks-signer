// Package caip implements Chain Agnostic Improvement Proposal (CAIP) standards
// for blockchain identifiers.
//
// This package provides a minimal, strict implementation of:
//   - CAIP-2: Blockchain ID Specification (chain_id)
//   - CAIP-10: Account ID Specification (account_id)
//   - CAIP-19: Asset Type and Asset ID Specification (asset_type, asset_id)
//
// Key features:
//   - Strict validation according to CAIP specifications
//   - Type-safe representations of identifiers
//   - Zero dependencies beyond standard library
//   - Thread-safe immutable types
//
// Example usage:
//
//	// Parse Ethereum mainnet chain
//	chain, err := caip.ParseChainID("eip155:1")
//
//	// Parse Ethereum account
//	account, err := caip.ParseAccountID("eip155:1:0xab5801a7d398351b8be11c439e05c5b3259aec9b")
//
//	// Parse USDC token on Ethereum
//	asset, err := caip.ParseAsset("eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
//
// Specifications:
//   - CAIP-2: https://chainagnostic.org/CAIPs/caip-2
//   - CAIP-10: https://chainagnostic.org/CAIPs/caip-10
//   - CAIP-19: https://chainagnostic.org/CAIPs/caip-19
package caip

import (
	"regexp"
)

// Regular expression patterns for CAIP identifiers.
// These are exported for use cases requiring raw pattern matching.
const (
	// PatternChainID matches CAIP-2 chain identifiers.
	PatternChainID = patternChainNamespace + ":" + patternChainReference

	// PatternAccountID matches CAIP-10 account identifiers.
	PatternAccountID = PatternChainID + ":" + patternAccountAddress

	// PatternAssetType matches CAIP-19 asset type identifiers.
	PatternAssetType = PatternChainID + "/" + patternAssetNamespace + ":" + patternAssetReference

	// PatternAssetID matches CAIP-19 asset instance identifiers.
	PatternAssetID = PatternAssetType + "(/" + patternTokenID + ")?"
)

// Component patterns used in CAIP identifiers.
const (
	// Chain components (CAIP-2).
	patternChainNamespace = `[-a-z0-9]{3,8}`
	patternChainReference = `[-_a-zA-Z0-9]{1,32}`

	// Account components (CAIP-10).
	patternAccountAddress = `[-.%a-zA-Z0-9]{1,128}`

	// Asset components (CAIP-19).
	patternAssetNamespace = `[-a-z0-9]{3,8}`
	patternAssetReference = `[-.%a-zA-Z0-9]{1,128}`
	patternTokenID        = `[-.%a-zA-Z0-9]{1,78}` //nolint:gosec // G101: a CAIP-19 token_id grammar, not a credential
)

// Precompiled regular expressions for validation.
// These are compiled once at package initialization for performance.
var (
	// Chain validation (CAIP-2).
	regexChainNamespace = regexp.MustCompile("^" + patternChainNamespace + "$")
	regexChainReference = regexp.MustCompile("^" + patternChainReference + "$")
	regexChainID        = regexp.MustCompile("^" + PatternChainID + "$")

	// Account validation (CAIP-10).
	regexAccountAddress = regexp.MustCompile("^" + patternAccountAddress + "$")
	regexAccountID      = regexp.MustCompile("^" + PatternAccountID + "$")

	// Asset validation (CAIP-19).
	regexAssetNamespace = regexp.MustCompile("^" + patternAssetNamespace + "$")
	regexAssetReference = regexp.MustCompile("^" + patternAssetReference + "$")
	regexTokenID        = regexp.MustCompile("^" + patternTokenID + "$")
	regexAssetType      = regexp.MustCompile("^" + PatternAssetType + "$")
	regexAssetID        = regexp.MustCompile("^" + PatternAssetID + "$")
)

// IsValidChainID checks if a string is a valid CAIP-2 chain identifier.
func IsValidChainID(s string) bool {
	return regexChainID.MatchString(s)
}

// IsValidAccountID checks if a string is a valid CAIP-10 account identifier.
func IsValidAccountID(s string) bool {
	return regexAccountID.MatchString(s)
}

// IsValidAssetType checks if a string is a valid CAIP-19 asset type.
func IsValidAssetType(s string) bool {
	return regexAssetType.MatchString(s)
}

// IsValidAssetID checks if a string is a valid CAIP-19 asset identifier.
func IsValidAssetID(s string) bool {
	return regexAssetID.MatchString(s)
}
