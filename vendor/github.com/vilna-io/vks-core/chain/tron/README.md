# chain/tron

Independent Go module implementing Tron mainnet (`tron:728126428`), Nile
(`tron:3448148188`) and Shasta (`tron:2494104990`) signing.

## Actions

The closed set is `transfer`, `trc20_transfer`, `contract_call`, `account_create`,
`stake`, `delegate_resource`, `undelegate_resource`, `unstake` and
`withdraw_unstaked`. Each returns `FormTransaction`, one contract and one signature.

Reference fields are 2-byte ref-block bytes, 8-byte ref-block hash and timestamp/
expiry milliseconds. Start is nonnegative, expiry is later and the window is at
most 24 hours. TAPOS is copied, never refreshed. Resource is bandwidth or energy;
delegation is unlocked (`lock=false`, `lock_period=0`). Account creation is normal.

TRC-20 amounts are canonical decimal integers from 1 through `2^256-1`.
Base58Check addresses must have the `0x41` prefix. Transfer calldata is exactly
`a9059cbb || pad32(recipient[1:]) || uint256be(amount)`. Token attachments are zero.
TRC-20 and generic calls require positive int64 fee limits; other actions use zero.
Generic calls preserve target, 0..MaxInt64 attached sun and opaque data, including
empty data. Owner is derived from the account key, not accepted from the payload.

## Encoding and verification

Native transfer retains its positional v1 layout without an action tag. Other
actions encode version, internal kind, action fields and reference; internal and
outer kind must agree and decoders require an exact end. Generic-call action
fields are target, int64 value, data bytes and int64 fee limit. The full payload
is bounded to 1 MiB. `DecodeParams` returns owned data even for expired history;
that does not authorize signing.

`Prepare`, `View` and `Assemble` share protobuf reconstruction and network/key/
suite validation. Digest is SHA-256(raw_data). Assembly requires exact plan and
signature coverage, low-S DER verification and recovered-key agreement. TxID is
the raw_data digest in hex. No RPC, resource estimates, balance or unstake-maturity
checks occur in this module.

Views contain reference metadata and nested `action`; amounts and fee limits are
decimal strings, times are JSON numbers. Generic data uses lowercase `0x` hex;
TAPOS hex has no prefix. A view describes signed facts, not calldata effects.

## Errors and vectors

Errors use the [chain sentinels](../README.md). Malformed payload/action bindings
fail rather than falling back to native transfer. `tron_raw_data.json` preserves
an independent native vector; `resource_actions.json` covers resource contracts,
integer boundaries and exact protobuf/view agreement. Offline vectors do not
prove execution on Nile or mainnet.
