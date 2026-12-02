# chain

The blockchain-family seam: address derivation, supported networks, typed
parameters, intent decoding, signing plans, views and signed-result assembly.
Core does not perform RPC, broadcast, balance checks or user authorization here.

## Composition and inputs

Applications construct an explicit `chain.Set`; there is no init-time registry.
`Set.Resolve` distinguishes unknown formats (`ErrUnsupportedAddressFormat`),
absent implementations (`ErrFamilyAbsent`) and unsupported networks
(`ErrChainGIDUnsupported`). Missing families must fail verification, never skip it.

`NewAccount` derives suite from the address format in `protocol` and validates
the key. Accounts bind a format, not a network. `NewIntent` accepts only the
family's own concrete `Params` and actions from `Actions()`. `DecodeParams`
returns owned structured parameters without RPC, keys or a clock. A structurally
readable historical intent is not permission to sign it.

`FormTransaction` is independently broadcastable; `FormIngredient` requires
external assembly. `Params.Form`, `View.Form` and `Assembled.Form` must agree.
`CheckIntentPayload` bounds each family payload to 1 MiB, not every canonical artifact.

## Prepare, view and assembly

`Prepare` validates network admission directly, including when no Set was used.
Where payloads bind a network or action, it checks agreement with the outer intent.
Plans contain indexed digest requests. `Assemble` requires exact, unique signature
coverage and independently rebuilds the intent/plan binding before assembly.
`View` returns the same ordered plan digests and family JSON signed facts, not
business interpretation or a replacement authorization decision.

[chaintest](../chaintest/README.md) checks the seam. Implemented families are
[EVM](evm/README.md), [Tron](tron/README.md) and [Bitcoin](bitcoin/README.md), each
in its own module. Solana is an unsupported fixture and must fail all signing paths.

## Errors

Use `errors.Is`. Input errors include `ErrParamsForeign`, `ErrKindUnsupported`,
`ErrIntentInvalid`, `ErrPublicKeyMalformed`, `ErrSuiteMismatch`,
`ErrRecipientInvalid` and `ErrInputForeign`. Assembly distinguishes
`ErrSignatureCountMismatch`, `ErrSignatureIndexUnknown`,
`ErrSignatureIndexDuplicated`, `ErrPlanMismatch` and `ErrAssemblyFailed`.
Format/network/composition errors are described above; families add local
sentinels where the seam has no equivalent.
