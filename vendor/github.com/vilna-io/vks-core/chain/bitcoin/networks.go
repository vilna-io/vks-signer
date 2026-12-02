package bitcoin

import (
	"fmt"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/vilna-io/cryptostd/caip"
	"github.com/vilna-io/vks-core/chain"
)

// networkNamespace is the CAIP-2 namespace of every Bitcoin chain id:
// "bip122:<genesis-hash-prefix>".
const networkNamespace = "bip122"

// mainnetName is the display name of the mainnet row, shared with the
// refusal text networkName builds so the linter sees one string, not three.
const mainnetName = "mainnet"

// The four references this family serves, each the first 32 hex characters
// of the network's genesis block hash -- CAIP-2's bip122 rule. A reference
// shorter than the full hash is the standard, not an abbreviation this
// project invented: 32 hex characters name one genesis unambiguously.
const (
	mainnetReference  = "000000000019d6689c085ae165831e93"
	testnet3Reference = "000000000933ea01ad0ee984209779ba"
	testnet4Reference = "00000000da84f2bafbbc53dee25a72ae"
	signetReference   = "00000008819873e925422c1ff0f99f7c"
)

// network is one row of the table paramsFor resolves chain ids against.
// name is the human-readable network name View's network field shows; params are the
// address-encoding parameters.
type network struct {
	reference string
	name      string
	params    *chaincfg.Params
}

// networkTable is the whole world this family knows. A function, not a
// package-level variable: the table is four rows, and a package-level
// variable would be the one piece of shared mutable state the family owns.
// testnet3, testnet4 and signet share one address encoding, so they share
// TestNet3Params -- but they keep separate rows and separate references,
// because they are three different chains and a chain id names one of them.
func networkTable() []network {
	return []network{
		{reference: mainnetReference, name: mainnetName, params: &chaincfg.MainNetParams},
		{reference: testnet3Reference, name: "testnet3", params: &chaincfg.TestNet3Params},
		{reference: testnet4Reference, name: "testnet4", params: &chaincfg.TestNet3Params},
		{reference: signetReference, name: "signet", params: &chaincfg.SigNetParams},
	}
}

// paramsFor resolves a CAIP-2 Bitcoin chain id onto its network parameters
// and its display name -- "testnet4 (bip122:00000000da84f2bafbbc53dee25a72ae)".
// The id is parsed with caip.ParseChainID rather than a bare colon split,
// so a string that is not a well-formed CAIP-2 chain id at all -- no
// colon, a malformed namespace, a reference over the length cap -- is
// refused with chain.ErrChainGIDUnsupported before the table is consulted.
// An unknown namespace or reference is refused with the same sentinel: the
// mistake it exists for is a mainnet account aimed at testnet or the
// reverse, and it must fail before anything is signed.
func paramsFor(chainGID string) (*chaincfg.Params, string, error) {
	parsed, err := caip.ParseChainID(chainGID)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %q is not a well-formed CAIP-2 chain id: %w",
			chain.ErrChainGIDUnsupported, chainGID, err)
	}

	if parsed.Namespace != networkNamespace {
		return nil, "", fmt.Errorf(
			"%w: %q is not a %s chain id",
			chain.ErrChainGIDUnsupported,
			chainGID,
			networkNamespace,
		)
	}

	for _, row := range networkTable() {
		if row.reference == parsed.Reference {
			return row.params, fmt.Sprintf("%s (%s:%s)", row.name, parsed.Namespace, parsed.Reference), nil
		}
	}

	return nil, "", fmt.Errorf("%w: unknown %s reference %q",
		chain.ErrChainGIDUnsupported, networkNamespace, parsed.Reference)
}
