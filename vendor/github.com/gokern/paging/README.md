# `paging`: validated list requests for SQL repositories

[![CI](https://github.com/gokern/paging/actions/workflows/ci.yml/badge.svg)](https://github.com/gokern/paging/actions/workflows/ci.yml)
[![Lint](https://github.com/gokern/paging/actions/workflows/lint.yml/badge.svg)](https://github.com/gokern/paging/actions/workflows/lint.yml)
[![CodeQL](https://github.com/gokern/paging/actions/workflows/codeql.yml/badge.svg)](https://github.com/gokern/paging/actions/workflows/codeql.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/gokern/paging.svg)](https://pkg.go.dev/github.com/gokern/paging)
[![Go Version](https://img.shields.io/github/go-mod/go-version/gokern/paging)](go.mod)
[![License](https://img.shields.io/github/license/gokern/paging)](LICENSE)

`paging` turns a raw list request (`limit`, `page`, `sort`) into a validated
`Pager`, then hands it to a repository as `LIMIT`, `OFFSET` and an `ORDER BY`
list. Each collection declares the sort fields it accepts, so a client-supplied
sort value can only ever select from that list.

## Install

```sh
go get github.com/gokern/paging
```

Requires Go 1.26+.

## Quick start

```go
type column string

const (
    createdAt column = "created_at"
    amount    column = "amount"
)

var errInvalidList = errors.New("invalid list request")

// Once per collection, at package scope: an unusable spec panics at startup.
// The builder receives the offending field and the allowed set, so the
// service can attach both to its own error.
var invoices = paging.NewSpec(paging.Rules[column]{
    MaxLimit:     100,
    DefaultLimit: 30,
    DefaultOrder: createdAt,
    AllowedOrder: []column{createdAt, amount},
}, func(field, allowed string) error {
    return fmt.Errorf("%w: sort field %q, allowed: %s", errInvalidList, field, allowed)
})

pager, err := invoices.Build(paging.Pagination{SortBy: "-amount", Limit: 20, Page: 3})
if err != nil {
    return err // wraps errInvalidList
}

sql := pager.ToPagerSQL()
orderBy := sql.OrderBy("invoices.id") // "amount DESC, invoices.id DESC"
// sql.Field() is "amount": the bare allowlisted name
// ... ORDER BY <orderBy> LIMIT sql.Limit() OFFSET sql.Offset()

params := pager.ToPagerParams()
totalPages := params.TotalPages(total) // for the response body
```

## Usage

**Sort syntax.** A sort value is a field name with an optional leading `-` for
descending. An empty value means the default order: ascending for
`Rules.Default`, descending for a `Spec` unless it is built with
`paging.AscendingDefault()`. A bare `-` is refused, never read as the default.

**Clamping.** `limit` and `page` are clamped: a missing or non-positive limit
becomes `DefaultLimit`, a limit above `MaxLimit` becomes `MaxLimit`, a
non-positive page becomes 1. An unknown sort field is refused
(`ErrInvalidOrderBy`). A contract that rejects an out-of-range limit or page
does so before calling this package.

**Without a `Spec`.** `Rules.New(limit, page, orderBy, desc)` does the same
resolution on already-split input and returns `ErrInvalidOrderBy` directly.
Call `Rules.MustValid` once at startup; it refuses a zero or inconsistent page
size and an allowed list that is empty or contains `""`.

**Refusals.** `NewSpec` takes a `func(field, allowed string) error`. `Build`
returns what it returns, wrapped with `werr`, so the service decides the error
type and keeps the field and the allowed set as data. If the builder returns
nil, `Build` still refuses, with `ErrInvalidOrderBy`.

**Tiebreaks.** `PagerSQL.OrderBy(tiebreak...)` returns the formatted list and
appends each tiebreak column with
the primary direction. Pass a unique column so rows with equal sort keys keep a
total order and `LIMIT`/`OFFSET` pages do not repeat or skip rows. Tiebreak
columns are written into the result verbatim: they must be program-owned
identifiers, never request input.

**Offsets.** Page depth is not bounded. `Offset` saturates at `MaxInt64`, so an
absurd page answers with an empty page instead of wrapping around to real rows.

**Zero value.** A zero `Pager` is invalid. `ToPagerSQL` and `ToPagerParams` panic
on it rather than produce `LIMIT 0`.

**Field name.** `PagerSQL.Field()` returns the allowlisted field alone, for
queries that select the order by name rather than by an `ORDER BY` fragment.

**Errors.** Every returned error is wrapped with
[`werr`](https://github.com/gokern/werr), so `errors.Is` finds the sentinel and
the call site is recorded.

## Development

```sh
mise run check   # lint, go mod tidy -diff, go test -race, govulncheck
```

## Links

- [API reference](https://pkg.go.dev/github.com/gokern/paging)
- [Changelog](CHANGELOG.md)
- [`werr`](https://github.com/gokern/werr), the error wrapper used here

## License

[MIT](LICENSE)
