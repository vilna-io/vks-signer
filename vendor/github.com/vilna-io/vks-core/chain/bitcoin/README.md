# chain/bitcoin

Independent Go module for single-key Bitcoin transfers and complete ordered
transactions. Address formats determine supported networks and ownership scripts.
No UTXO lookup, coin reservation, balance read or broadcast occurs here.

Supported account formats are `p2wpkh`, `p2sh` (P2SH-P2WPKH) and their
`-testnet` variants, on mainnet, testnet3, testnet4 and signet as applicable.
P2TR/Schnorr, P2PKH and P2WSH signing are not implemented here. Matching the
curve alone is insufficient: the account suite must be ECDSA. Even another
SegWit script form for the same key is a foreign input when it differs from
the account's selected format.

## Inputs and constraints

`NewIntent` validates family, closed action kind and concrete params type.
`DecodeParams` returns owned structured data. Complete transactions preserve
input/output order, sequences, version and lock time; they are not reselected as
transfers. Accounts use secp256k1 keys; script-only P2WSH has no single-key suite.

Inputs must spend the account format's exact scriptPubKey. Duplicate decoded
outpoints, malformed txids, zero amounts, more than 500 inputs and values outside
the signed int64 wire range are rejected. Recipients must match the intended
network. Change and recipient outputs must obey dust policy. Input value must
exceed output value; fees must be positive and at least 1 sat/vB under the
conservative size estimate. Size policy uses a 100000-vB bound, CompactSize
lengths and the unspendable-script dust exemption.

Bitcoin sighashes do not identify the network. `Prepare` must therefore enforce
`Networks(format)` even on direct calls without `Set.Resolve`. Network admission
is not a cryptographic proof of chain identity.

## Assembly and views

`Prepare` builds per-input digest requests. `Assemble` independently rebuilds
and checks the plan, requires exact signature coverage, rejects invalid/high-S
signatures and runs script verification before returning bytes and transaction ID.
Views retain all ordered outputs/scripts, including outputs without a decoded
address and OP_RETURN. An own-account output is not proof of change or refund.

## Errors and vectors

Use [chain sentinels](../README.md), including `ErrInputForeign`,
`ErrRecipientInvalid`, `ErrIntentInvalid`, `ErrPlanMismatch` and `ErrAssemblyFailed`.
Local `ErrFeeInvalid` identifies fee failures; `ErrDustOutput` identifies dust.
Do not infer spendability or current availability from static acceptance.

Owning vectors cover addresses/scripts, views and the published BIP143 example.
They establish offline encoding and signing behavior, not live UTXO availability.
