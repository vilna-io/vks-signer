# `uid`: typed UUIDs for Go

[![CI](https://github.com/gokern/uid/actions/workflows/ci.yml/badge.svg)](https://github.com/gokern/uid/actions/workflows/ci.yml)
[![Lint](https://github.com/gokern/uid/actions/workflows/lint.yml/badge.svg)](https://github.com/gokern/uid/actions/workflows/lint.yml)
[![CodeQL](https://github.com/gokern/uid/actions/workflows/codeql.yml/badge.svg)](https://github.com/gokern/uid/actions/workflows/codeql.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/gokern/uid.svg)](https://pkg.go.dev/github.com/gokern/uid)
[![License](https://img.shields.io/github/license/gokern/uid)](LICENSE)

`uid.UUID[T]` is a [`google/uuid`](https://github.com/google/uuid) UUID that
the compiler keeps apart from every other `uid.UUID[U]`. An invoice id cannot
be passed where a customer id is expected, and a JSON payload carries it as a
string, not as an array of 16 numbers.

## Quick start

```sh
go get github.com/gokern/uid
```

Requires Go 1.26+.

```go
type (
    invoiceTag  struct{}
    customerTag struct{}

    InvoiceID  = uid.UUID[invoiceTag]
    CustomerID = uid.UUID[customerTag]
)

id := uid.New[invoiceTag]() // UUIDv7, no error to handle
var c CustomerID = id       // compile error: different types
```

## Usage

Generation never returns an error: the system random source does not fail on a
supported Go version.

| Function | Result |
|---|---|
| `New[T]()` | UUIDv7, time-ordered; the default for stored or indexed ids |
| `NewRandom[T]()` | UUIDv4; for opaque tokens whose creation time must not be inferable |
| `FromName[T](namespace, name)` | UUIDv5; the same inputs give the same id |
| `From[T](u)` | tags an existing `uuid.UUID` |

Parsing comes in two strengths. Both fail with `uid.ErrInvalid`, which never
contains the rejected input.

| Function | Accepts |
|---|---|
| `Parse[T](s)` | every spelling `uuid.Parse` accepts: hyphenated, 32 hex digits, `urn:uuid:` prefixed, brace wrapped, either case |
| `ParseCanonical[T](s)` | exactly what `String` produces: 36 characters, lowercase, hyphenated. Use it where a protocol fixes the text form |

`UnmarshalText` and `Scan` decode like `Parse`. The nil UUID is the zero value;
`IsZero` reports it, and `ParseCanonical` accepts it, so rejecting it is the
caller's decision.

Methods: `String`, `UUID` (the untagged value), `IsZero`, `Compare` (byte
order, which is creation order for v7), `MarshalText`/`UnmarshalText`
(`encoding/json` writes a string, also for map keys) and `Value`/`Scan` for
`database/sql`. `Scan` reads a nil source as the nil UUID, and `Value` writes
the nil UUID as the all-zero string, never as `NULL`; model an absent id with a
nullable wrapper.

## Development

```sh
mise install     # pins golangci-lint and govulncheck
mise run check   # lint, tidy, race tests, govulncheck
```

## Links

- [API reference](https://pkg.go.dev/github.com/gokern/uid)
- [Changelog](CHANGELOG.md)

## License

MIT, see [LICENSE](LICENSE).
