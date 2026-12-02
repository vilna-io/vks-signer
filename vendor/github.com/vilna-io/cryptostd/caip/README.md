# CAIP - Chain Agnostic Improvement Proposal

Import: `github.com/vilna-io/cryptostd/caip`. No dependencies outside the standard library; testify in tests only.

Go implementation of CAIP standards for blockchain identifiers.

## Standards

- **[CAIP-2](https://chainagnostic.org/CAIPs/caip-2)** - Blockchain ID
- **[CAIP-10](https://chainagnostic.org/CAIPs/caip-10)** - Account ID
- **[CAIP-19](https://chainagnostic.org/CAIPs/caip-19)** - Asset Type and Asset ID

## Formats

| Type | Format | Example |
|------|--------|---------|
| Chain ID | `{namespace}:{reference}` | `eip155:1` |
| Account ID | `{chain_id}:{address}` | `eip155:1:0xab5801a7d398351b8be11c439e05c5b3259aec9b` |
| Asset Type | `{chain_id}/{namespace}:{reference}` | `eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48` |
| Asset ID | `{chain_id}/{namespace}:{reference}/{token_id}` | `eip155:1/erc721:0x06012c8cf97bead5deae237070f9587f8e7a266d/771769` |

## Quick Examples

```go
// Parse identifiers
chain, _ := caip.ParseChainID("eip155:1")
account, _ := caip.ParseAccountID("eip155:1:0xab5801a7d398351b8be11c439e05c5b3259aec9b")
asset, _ := caip.ParseAsset("eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")

// Check types
if asset.IsNative() { /* ETH, BTC, ATOM, etc. */ }
if asset.IsNFT() { /* ERC-721, ERC-1155 with token ID */ }
```

## Common Identifiers

### Chains
- `eip155:1` - Ethereum Mainnet
- `eip155:137` - Polygon
- `eip155:56` - BNB Smart Chain
- `cosmos:cosmoshub-4` - Cosmos Hub
- `bip122:000000000019d6689c085ae165831e93` - Bitcoin

### Native Assets
- `eip155:1/slip44:60` - ETH
- `eip155:137/slip44:966` - MATIC
- `cosmos:cosmoshub-4/slip44:118` - ATOM
- `bip122:000000000019d6689c085ae165831e93/slip44:0` - BTC

### Tokens
- `eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48` - USDC on Ethereum
- `eip155:137/erc20:0x2791bca1f2de4661ed88a30c99a7a9449aa84174` - USDC on Polygon
- `eip155:1/erc721:0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d` - Bored Ape Yacht Club

## Namespaces

### Chain Namespaces
- `eip155` - EVM chains
- `bip122` - Bitcoin-based chains
- `cosmos` - Cosmos SDK chains
- `polkadot` - Polkadot/Substrate
- `solana` - Solana

### Asset Namespaces
- `slip44` - Native assets
- `erc20` - Fungible tokens
- `erc721` - NFTs
- `erc1155` - Multi-tokens
- `spl` - Solana tokens