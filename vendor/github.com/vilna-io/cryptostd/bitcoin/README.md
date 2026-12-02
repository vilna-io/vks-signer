# bitcoin

Bitcoin address: parsing of P2PKH, P2SH, P2WPKH, P2WSH and P2TR on mainnet
and testnet, the network and format behind an address, its payload, its
scriptPubKey, and derivation from a public key.

Import: `github.com/vilna-io/cryptostd/bitcoin`.

## API

- `type Network uint8` and `type Format uint8` with their constants
- `type Address struct` (network, format, payload)
- `Parse(address string) (Address, error)` detects network and format; the address must
  belong to the network its prefix names (a regtest `bcrt1` string is refused), bech32 may be
  all lower or all upper case
- `FromPayload(net Network, format Format, payload []byte) (Address, error)`
  and `UnsafeFromPayload` build an address from a hash160 or witness program
- `FromPublicKey(net Network, format Format, hexPubKey string) (Address, error)`
  derives P2PKH, P2SH-P2WPKH, P2WPKH or P2TR from a secp256k1 public key
- `(Address) String() string` and `ToString() (string, error)` encode;
  `Network()`, `Format()`, `Payload()`, `PayloadCopy()` read the parts;
  `ScriptPubKey() ([]byte, error)` builds the output script
- `ErrInvalidAddress`, `ErrInvalidPublicKey`

## Dependencies

`github.com/btcsuite/btcd/address/v2`, `chaincfg/v2`, `txscript/v2`, `btcec/v2`.

## Example

```go
addr, err := bitcoin.Parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
if err != nil {
    return err
}
script, err := addr.ScriptPubKey()
```

## Split btcd migration

The public facade and cryptostd-owned error sentinels are preserved. Address primitives now use `address/v2`; bitcoin no longer depends on btcutil. Errors from these dependencies retain wrapping but have new package identities. Callers using `errors.Is` or `errors.As` with legacy btcutil/bech32 errors must migrate to the corresponding v2 imports. `btcec/v2` remains unchanged. This migration does not connect the independent cryptostd modules.
