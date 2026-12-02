# tron

Tron address: Base58Check parsing and encoding, the 21-byte form with the
`0x41` network prefix, hex form, and derivation from a public key.

Import: `github.com/vilna-io/cryptostd/tron`.

## API

- `type Address [21]byte`
- `Parse(s string) (Address, error)` accepts Base58Check (`T…`) with checksum
  validation
- `FromHex(str string) (Address, error)` accepts 20-byte (prefix added) or
  21-byte hex, with or without `0x`
- `FromBytes(b []byte) (Address, error)` accepts 20 or 21 bytes
- `FromPublicKey(hexPubKey string) (Address, error)` derives the address from
  a secp256k1 public key
- `UnsafeParse`, `UnsafeFromHex`, `UnsafeFromBytes` skip validation
- `(Address) String() string` and `ToBase58()` return Base58Check; `ToHex()`
  returns the 21-byte hex; `Bytes()` returns a copy
- `ErrInvalidAddress`, `ErrInvalidPublicKey`

## Dependencies

`github.com/btcsuite/btcd/btcec/v2`, `github.com/btcsuite/btcd/btcutil/base58`,
`golang.org/x/crypto/sha3`.

## Example

```go
addr, err := tron.Parse("TJb6iiMA2AEv8X2TyY9iehz3VGQQbfFjJm")
if err != nil {
    return err
}
fmt.Println(addr.ToHex())
```
