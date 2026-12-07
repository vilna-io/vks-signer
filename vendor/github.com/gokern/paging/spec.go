package paging

import (
	"github.com/gokern/werr/v2"
)

// Pagination is the raw list request as a transport hands it over: a sort
// field that may carry a leading '-' for descending, and a limit and page
// that may be absent, zero or negative.
type Pagination struct {
	SortBy SortField
	Limit  int
	Page   int
}

// Spec binds one collection's rules to the refusal its service answers with.
//
// Without it every service writes out the same conversion: the same
// "empty sort means the default order" fallback, the same validate-then-resolve
// order and the same refusal, differing only in a sort enum and an error. The
// order inside [Spec.Build] is the part a copy gets wrong:
// [SortField.Validate] runs before the fallback, so a syntactically broken
// sort is refused rather than silently replaced by the default.
//
// Build it once per collection, at package scope: [NewSpec] panics on an
// unusable spec, so a mistake is a startup failure rather than a refusal at
// the first request.
type Spec[T ~string] struct {
	rules    Rules[T]
	fallback SortField
	refuse   func(field, allowed string) error
}

// SpecOption adjusts a [Spec] at construction.
type SpecOption func(*specConfig)

type specConfig struct {
	ascending bool
}

// AscendingDefault makes a request with an empty sort resolve to the default
// order ascending. Without it the default order is descending, newest first.
func AscendingDefault() SpecOption {
	return func(c *specConfig) { c.ascending = true }
}

// NewSpec fixes the rules and the refusal of this collection. The page-size
// bounds and the default order come from rules.
//
// refuse builds the error for a sort field that is not allowed. It receives
// the offending field name (without any "-" prefix) and the allowed fields as
// [Rules.AllowedOrderAsString] renders them, so the caller can attach both as
// error parameters and classify the error as it sees fit. This package cannot
// know the caller's error registry, so nothing is looked up. A nil refuse
// panics here, as does a rule set that fails [Rules.MustValid], so a mistake
// is a startup failure rather than a wrong status at request time.
func NewSpec[T ~string](
	rules Rules[T],
	refuse func(field, allowed string) error,
	opts ...SpecOption,
) Spec[T] {
	if refuse == nil {
		panic("paging: a spec needs the refusal builder")
	}

	var cfg specConfig
	for _, opt := range opts {
		opt(&cfg)
	}

	fallback := SortField("-" + string(rules.DefaultOrder))
	if cfg.ascending {
		fallback = SortField(rules.DefaultOrder)
	}

	return Spec[T]{
		rules:    rules.MustValid(),
		fallback: fallback,
		refuse:   refuse,
	}
}

// Build resolves a raw request into a pager, or refuses it with the error the
// spec's refusal builder returns. Limit and page are clamped. A sort field
// outside the allowed set and a bare direction ("-") are both refused; the
// refusal never carries this package's own [ErrInvalidOrderBy] unless the
// builder returns nothing.
func (s Spec[T]) Build(request Pagination) (Pager[T], error) {
	if request.SortBy.Validate() != nil {
		return Pager[T]{}, s.refusal(request.SortBy.Field())
	}

	sortBy := request.SortBy
	if sortBy == "" {
		sortBy = s.fallback
	}

	pager, err := s.rules.New(request.Limit, request.Page, sortBy.Field(), sortBy.Desc())
	if err != nil {
		return Pager[T]{}, s.refusal(sortBy.Field())
	}

	return pager, nil
}

// refusal never returns nil: a builder that returns nil must not turn a
// refused request into a success.
func (s Spec[T]) refusal(field string) error {
	err := s.refuse(field, s.rules.AllowedOrderAsString())
	if err == nil {
		err = ErrInvalidOrderBy
	}

	return werr.Wrap(err)
}
