package caip

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidAssetType indicates that an asset type doesn't conform to CAIP-19.
	ErrInvalidAssetType = errors.New("invalid asset type")

	// ErrInvalidAssetID indicates that an asset identifier doesn't conform to CAIP-19.
	ErrInvalidAssetID = errors.New("invalid asset id")

	// ErrInvalidAssetNamespace indicates an invalid asset namespace component.
	ErrInvalidAssetNamespace = errors.New("invalid asset namespace")

	// ErrInvalidAssetReference indicates an invalid asset reference component.
	ErrInvalidAssetReference = errors.New("invalid asset reference")

	// ErrInvalidTokenID indicates an invalid token ID component.
	ErrInvalidTokenID = errors.New("invalid token id")
)

// Asset represents an asset identifier according to CAIP-19 specification.
//
// An asset can be either:
//   - Asset Type: identifies a class of assets (e.g., all USDC tokens)
//   - Asset ID: identifies a specific asset instance (e.g., NFT with specific token ID)
//
// Format:
//   - Asset Type: "{chain_id}/{asset_namespace}:{asset_reference}"
//   - Asset ID: "{chain_id}/{asset_namespace}:{asset_reference}/{token_id}"
//
// Examples:
//   - "eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48" - USDC token contract
//   - "eip155:1/erc721:0x06012c8cf97bead5deae237070f9587f8e7a266d/771769" - Specific CryptoKitty
//   - "eip155:1/slip44:60" - Native Ether
//   - "cosmos:cosmoshub-4/slip44:118" - Native ATOM
type Asset struct {
	// ChainID identifies the blockchain where the asset exists
	ChainID ChainID `json:"chain_id"`

	// Namespace identifies the asset standard (e.g., "erc20", "erc721", "slip44")
	// Pattern: [-a-z0-9]{3,8}
	Namespace string `json:"namespace"`

	// Reference identifies the asset within the namespace
	// For tokens: contract address
	// For native assets: SLIP-44 coin type
	// Pattern: [-.%a-zA-Z0-9]{1,128}
	Reference string `json:"reference"`

	// TokenID optionally identifies a specific instance of the asset
	// Only present for Asset IDs, not Asset Types
	// Pattern: [-.%a-zA-Z0-9]{1,78}
	TokenID string `json:"token_id,omitempty"`
}

// NewAsset creates an Asset from its components.
//
// All components are validated according to CAIP-19 specification:
//   - chainID: must be valid according to CAIP-2
//   - namespace: [-a-z0-9]{3,8}
//   - reference: [-.%a-zA-Z0-9]{1,128}
//   - tokenID: [-.%a-zA-Z0-9]{1,78} (optional, empty string for Asset Types)
//
// Returns an error if validation fails.
func NewAsset(chainID ChainID, namespace, reference, tokenID string) (Asset, error) {
	asset := Asset{
		ChainID:   chainID,
		Namespace: namespace,
		Reference: reference,
		TokenID:   tokenID,
	}

	err := asset.Validate()
	if err != nil {
		return Asset{}, err
	}

	return asset, nil
}

// ParseAsset parses a CAIP-19 asset identifier string.
//
// The input can be either:
//   - Asset Type: "{chain_id}/{namespace}:{reference}"
//   - Asset ID: "{chain_id}/{namespace}:{reference}/{token_id}"
//
// Returns an error if the format is invalid or components don't meet CAIP-19 requirements.
//
// Example:
//
//	// Parse an ERC-20 token (Asset Type)
//	asset, err := ParseAsset("eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
//	if err != nil {
//	    // handle error
//	}
//	fmt.Println(asset.Namespace) // "erc20"
//	fmt.Println(asset.Reference) // "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
//	fmt.Println(asset.TokenID)   // "" (empty for Asset Type)
//
//	// Parse an NFT (Asset ID)
//	nft, err := ParseAsset("eip155:1/erc721:0x06012c8cf97bead5deae237070f9587f8e7a266d/771769")
//	if err != nil {
//	    // handle error
//	}
//	fmt.Println(nft.TokenID) // "771769"
func ParseAsset(s string) (Asset, error) {
	// First split: separate chain_id from the rest
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return Asset{}, fmt.Errorf(
			"%w: expected format 'chain_id/namespace:reference[/token_id]', got '%s'",
			ErrInvalidAssetType, s)
	}

	// Parse chain ID
	chainID, err := ParseChainID(parts[0])
	if err != nil {
		return Asset{}, fmt.Errorf("%w: %w", ErrInvalidAssetType, err)
	}

	// Now parse the asset part, which might contain a token ID
	assetPart := parts[1]

	// Check if there's a token ID (second "/" after namespace:reference)
	var namespace, reference, tokenID string

	// Split by "/" to check for token ID
	assetParts := strings.SplitN(assetPart, "/", 2)

	// Parse namespace:reference
	namespaceParts := strings.SplitN(assetParts[0], ":", 2)
	if len(namespaceParts) != 2 {
		return Asset{}, fmt.Errorf(
			"%w: expected 'namespace:reference' format, got '%s'",
			ErrInvalidAssetType,
			assetParts[0],
		)
	}

	namespace = namespaceParts[0]
	reference = namespaceParts[1]

	// Check if we have a token ID
	if len(assetParts) == 2 {
		tokenID = assetParts[1]
	}

	return NewAsset(chainID, namespace, reference, tokenID)
}

// Validate checks if the Asset conforms to CAIP-19 specification.
//
// This includes:
//   - Valid ChainID according to CAIP-2
//   - Valid namespace format
//   - Valid reference format
//   - Valid token ID format (if present)
//
// Returns nil if valid, otherwise returns an error describing the validation failure.
func (a Asset) Validate() error {
	err := a.ChainID.Validate()
	if err != nil {
		return err
	}

	if !regexAssetNamespace.MatchString(a.Namespace) {
		return fmt.Errorf("%w: '%s' must match pattern [-a-z0-9]{3,8}", ErrInvalidAssetNamespace, a.Namespace)
	}

	if !regexAssetReference.MatchString(a.Reference) {
		return fmt.Errorf("%w: '%s' must match pattern [-.%%a-zA-Z0-9]{1,128}", ErrInvalidAssetReference, a.Reference)
	}

	if a.TokenID != "" && !regexTokenID.MatchString(a.TokenID) {
		return fmt.Errorf("%w: '%s' must match pattern [-.%%a-zA-Z0-9]{1,78}", ErrInvalidTokenID, a.TokenID)
	}

	return nil
}

// String returns the CAIP-19 string representation of the asset.
//
// Returns:
//   - "{chain_id}/{namespace}:{reference}" for Asset Types
//   - "{chain_id}/{namespace}:{reference}/{token_id}" for Asset IDs
func (a Asset) String() string {
	base := fmt.Sprintf("%s/%s:%s", a.ChainID.String(), a.Namespace, a.Reference)
	if a.TokenID != "" {
		return base + "/" + a.TokenID
	}

	return base
}

// IsAssetType returns true if this represents an Asset Type (no specific token ID).
func (a Asset) IsAssetType() bool {
	return a.TokenID == ""
}

// IsAssetID returns true if this represents a specific Asset ID (has token ID).
func (a Asset) IsAssetID() bool {
	return a.TokenID != ""
}

// IsNative returns true if the asset is a native blockchain asset (SLIP-44).
//
// Native assets use the "slip44" namespace and reference the coin type from SLIP-44.
// Examples:
//   - "eip155:1/slip44:60" - Ether
//   - "cosmos:cosmoshub-4/slip44:118" - ATOM
func (a Asset) IsNative() bool {
	return a.Namespace == "slip44"
}

// IsFungible returns true if this is likely a fungible token.
//
// Note: This is a heuristic based on common namespaces.
// Some namespaces like "erc1155" can contain both fungible and non-fungible tokens.
func (a Asset) IsFungible() bool {
	switch a.Namespace {
	case "erc20", "slip44", "spl", "bep20", "tep74":
		return true
	default:
		// For erc1155 and unknown namespaces, we can't determine fungibility
		// from the namespace alone
		return false
	}
}

// IsNFT returns true if this is likely a non-fungible token.
//
// Note: This is a heuristic based on common namespaces.
func (a Asset) IsNFT() bool {
	switch a.Namespace {
	case "erc721":
		return true
	case "erc1155":
		// ERC-1155 can be NFT if it has a token ID
		return a.TokenID != ""
	default:
		return false
	}
}

// Chain returns the chain identifier part of the asset.
// This is a convenience method equivalent to accessing the ChainID field.
func (a Asset) Chain() ChainID {
	return a.ChainID
}
