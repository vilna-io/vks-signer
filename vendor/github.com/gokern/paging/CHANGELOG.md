# Changelog

Notable changes to `paging`. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

Initial public version.

### Added

- `Rules[T]` with `MustValid`, `New`, `Default` and `AllowedOrderAsString`:
  the closed vocabulary of one collection (page-size bounds, allowed sort
  fields, default order) and its resolution of a raw request into a `Pager[T]`.
- `Pager[T]` with unexported fields, and its two views: `PagerSQL` for
  repositories and `PagerParams` for response metadata.
- `PagerSQL.OrderBy(tiebreak ...string)` formats the `ORDER BY` list, with the
  tiebreak columns carrying the primary direction. `PagerSQL.Field()` returns
  the allowlisted order field alone. `Asc` and `Desc` report the direction.
- `Spec[T]`, `NewSpec` and `Spec.Build`: a collection's rules bound to a
  refusal builder `func(field, allowed string) error`, so the service attaches
  the field and the allowed set to its own error.
- `AscendingDefault()`, a `SpecOption`: an empty sort resolves to the default
  order ascending instead of descending.
- `SortField`, `ParseSortField`, `TotalPages`.

### Behaviour

- `PagerSQL.OrderBy` returns the formatted list (`"created_at DESC"`), not the
  bare field name; use `PagerSQL.Field` for the name.
- A bare direction (`"-"`) is refused by `SortField.Validate`, which runs
  before the default order is applied; it is never read as "default,
  descending". `Rules.New` receives the field already split and is unaffected.
- An empty sort resolves to the default order ascending in `Rules.Default` and
  descending in `Spec` (ascending with `AscendingDefault`).
- `Rules.MustValid` panics on an `AllowedOrder` that contains the empty
  string.
- The zero `Pager` is invalid; `ToPagerSQL` and `ToPagerParams` panic on it
  instead of producing `LIMIT 0`.
- Out-of-range limit and page are clamped. A page past the end is not
  bounded: `Pager.Offset` saturates at `MaxInt64`.
- `TotalPages(total int64, limit uint64) int` returns at least 1 and
  saturates at the largest `int`.
- `ErrInvalidOrderBy` reads `"paging: invalid order field"`. Every returned
  error is wrapped with `werr`.
- `NewSpec` takes its page-size bounds from `Rules` rather than fixed
  constants.
- There is no `OrderBySQL`, and the limit, page and order helpers are
  unexported.
