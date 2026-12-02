# evm

EVM (Ethereum and compatible chains) address: parsing with EIP-55 checksum
validation, construction from bytes or from a public key, checksummed output.

Import: `github.com/vilna-io/cryptostd/evm`.

## API

- `type Address [20]byte`
- `Parse(s string) (Address, error)` accepts 40 hex characters, with or
  without `0x`; a mixed-case input must carry a valid EIP-55 checksum,
  all-lowercase and all-uppercase input is accepted as is
- `ParseAnyCase(s string) (Address, error)` accepts the same hex syntax in
  any letter case without verifying the input checksum; `String()` returns EIP-55
- `FromBytes(b []byte) (Address, error)` requires exactly 20 bytes
- `FromPublicKey(hexPubKey string) (Address, error)` derives the address from
  a secp256k1 public key, compressed or uncompressed hex
- `UnsafeFromHex(s string) Address`, `UnsafeFromBytes(b []byte) Address` skip
  validation for inputs already known to be valid
- `(Address) String() string` returns the EIP-55 checksummed form;
  `ToHex()` is the same; `Bytes()` returns a copy of the 20 bytes
- `ErrInvalidAddress`, `ErrInvalidPublicKey`

## Dependencies

`github.com/btcsuite/btcd/btcec/v2` (public key parsing), `golang.org/x/crypto/sha3` (Keccak-256). Pure Go, no cgo.

## Example

```go
addr, err := evm.Parse("0xcF6BB5389c92Bdda8a3747Ddb454cB7a64626C63")
if err != nil {
    return err
}
fmt.Println(addr.String())
```
