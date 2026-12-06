# Independent EVM view fixtures

These four fixtures copy the EVM family's golden view vectors introduced in `github.com/vilna-io/vks-core/chain/evm` v0.6.0:

| Local file | Original vector |
| --- | --- |
| `core-evm-view-envelope.json` | `view_envelope.json` |
| `core-evm-view-sponsor-delegation.json` | `view_sponsor_delegation.json` |
| `core-evm-view-delegation.json` | `view_delegation.json` |
| `core-evm-view-sponsored.json` | `view_sponsored.json` |

The v0.6.0 vectors render int64 view fields as decimal strings, preserving JavaScript precision. The sponsor is the secp256k1 generator point, matching this suite's `generatorPoint()`. Its address is derived by the family, not hardcoded by the fixture consumer. Signatures inside `ingredient_hex` use private key 2 and go-ethereum's independent signing implementation rather than the family's `Assemble`.

These copied vectors exercise authorization and refusal paths with independently signed ingredients. Do not regenerate them from the implementation under test merely to make assertions pass.
