# chain/evm

Independent Go module implementing the EVM `chain.Family`: EIP-55 addresses,
self-paid type-2 transactions, sponsored ingredients and sponsor envelopes.
No RPC, ABI interpretation, balance checks or broadcasting occurs here.

## Inputs and signing

Actions include native transfer, ERC-20 transfer/approval, opaque contract calls,
sponsor envelopes and sponsor delegation. `NewIntent` checks family, closed kind
and concrete params type. `DecodeParams` preserves owned action data.
`Prepare`, `View` and `Assemble` share validated reconstruction. Outer network
and action must match the canonical payload; a mismatch is `chain.ErrIntentInvalid`.
The full family payload is limited to 1 MiB.

Contract calls require a destination (no contract creation), canonical uint256
value including zero and exact data bytes. Empty data is valid. Views show
normalized EIP-55 destinations and lowercase hex data without guessing effects.

Self-paid actions produce type-2 signing hashes. Sponsored actions produce an
ingredient, not a standalone transaction. With authorization, signing order is
`authorization` then `action`; otherwise the plan contains only `action`.
The ingredient ID is the HandleOps digest, not a broadcast transaction hash.

## Sponsorship constraints

The EIP-712 domain is `EIP712Domain(uint256 chainId,address verifyingContract)`;
the verifying contract is the account, not the delegate. The signed structure is
`HandleOps(bytes32 data,uint256 nonce,address sponsor)`, with exact typehash spelling.
Delegate nonce is distinct from EVM account nonce. Delegate addresses must match
the configured network table, and self-sponsorship is rejected. The table allows
the Dfns EIP-7702 delegate `0xa34E1E389097409aA65Ff374Af50B402E4A8F5C3`, deployed
with identical bytecode on Ethereum mainnet (1), BNB Smart Chain (56), Ethereum
Sepolia (11155111), Ethereum Hoodi (560048) and BNB Smart Chain Testnet (97).
Sponsored actions on other chains are rejected.

Sponsor envelopes validate ingredient form, low-S action signatures, recovered
user address, exact packed-user-operation framing and authorization network,
delegate and nonce constraints. The sponsor confirms gas payment, not a business
interpretation of the inner target/value/data. Outer native value is zero.

Ingredient encoding is positional version 1, with separate presence flags for
action and authorization; at least one is required. Decoding rejects wrong
versions, noncanonical scalars, invalid lengths, empty ingredients and trailing
bytes. Assembly independently rebuilds digests, checks plan equality, verifies
low-S signatures and confirms recovered public keys/addresses.

## Errors and vectors

`chain.ErrIntentInvalid` covers malformed or inconsistent payloads;
`ErrKindUnsupported` covers actions outside `Actions()`. Other errors use the
[chain sentinels](../README.md) and [secp256k1 errors](../../secp256k1/README.md).
`ErrPlanMismatch` must not be replaced with silent rebuilding of a different plan.

Owning vectors cover addresses, type-2 hashes, ERC-20 calldata, authorization,
HandleOps, sponsor type-4 assembly and action views. They establish offline byte
behavior, not successful on-chain execution or contract safety.
