// Package paging turns a raw list request (limit, page, sort) into a validated
// [Pager] and exposes it to SQL repositories and to response metadata.
//
// A [Rules] value is a collection's closed vocabulary: the page-size bounds
// and the sort fields a client may ask for. [Rules.MustValid] refuses an
// unusable vocabulary at startup, and [Rules.New] resolves a request against
// it. [NewSpec] binds a [Rules] to a refusal builder, so every refusal of one
// collection is built and classified the same way.
//
// # Clamping
//
// Out-of-range limit and page values are clamped: a missing or non-positive
// limit becomes the default, a limit above the maximum becomes the maximum,
// and a non-positive page becomes page 1. An unknown sort field is refused.
// A contract that rejects an out-of-range limit or page does so before
// calling this package.
//
// # Sort syntax
//
// A sort value is a field name with an optional leading "-" for descending
// order ("created_at", "-created_at"). An empty value means "the default
// order": ascending for [Rules.Default], descending for a [Spec] unless it
// is built with [AscendingDefault]. A bare "-" names no field and is refused
// by [SortField.Validate] before any default is applied, so it never silently
// turns into the default.
//
// # SQL
//
// [Pager.ToPagerSQL] returns the repository-facing view. Its OrderBy method
// takes the unique tiebreak columns of the query, so LIMIT/OFFSET pages stay
// deterministic; its Field method returns the allowlisted field name alone.
// Page depth is not bounded: an absurd page produces a saturated OFFSET that
// answers with an empty page.
package paging
