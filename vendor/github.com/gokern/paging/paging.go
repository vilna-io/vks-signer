package paging

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
)

// ErrInvalidOrderBy is returned when an order field is not allowed.
var ErrInvalidOrderBy = errors.New("paging: invalid order field")

// Rules defines the configuration for creating a paginated and sortable Pager.
// It specifies defaults, limits, and allowed order fields. Every field is
// mandatory: MustValid rejects a zero MaxLimit (there is no "unlimited" mode),
// a DefaultLimit outside (0, MaxLimit], and an empty or inconsistent
// AllowedOrder.
type Rules[T ~string] struct {
	MaxLimit     uint64 // Maximum allowed limit per page
	DefaultLimit uint64 // Limit used when none, or a non-positive one, is requested
	DefaultOrder T      // Order field used when none is requested
	AllowedOrder []T    // Closed allowlist of order fields; it never contains ""
}

// MustValid validates the Rules configuration and panics if it is invalid. It
// checks that AllowedOrder is not empty and holds no empty field,
// DefaultOrder is in AllowedOrder, MaxLimit is set, and DefaultLimit lies in
// (0, MaxLimit]. It returns Rules for chaining. An empty field is refused
// because an empty request value always means "the default order", so an
// empty allowed field could never be requested. A zero MaxLimit would
// disable the cap, and a DefaultLimit above MaxLimit would let the
// absent-limit path exceed the declared maximum.
func (r Rules[T]) MustValid() Rules[T] {
	if len(r.AllowedOrder) == 0 {
		panic("paging: AllowedOrder must not be empty")
	}

	if slices.Contains(r.AllowedOrder, "") {
		panic("paging: AllowedOrder must not contain an empty field")
	}

	if !slices.Contains(r.AllowedOrder, r.DefaultOrder) {
		panic(fmt.Sprintf("paging: DefaultOrder %q is not in AllowedOrder", r.DefaultOrder))
	}

	if r.MaxLimit == 0 {
		panic("paging: MaxLimit must be greater than zero")
	}

	if r.DefaultLimit == 0 || r.DefaultLimit > r.MaxLimit {
		panic(
			fmt.Sprintf(
				"paging: DefaultLimit %d must be in (0, MaxLimit=%d]",
				r.DefaultLimit,
				r.MaxLimit,
			),
		)
	}

	return r
}

// New resolves a raw request into a Pager. An empty orderBy selects
// DefaultOrder; a field outside AllowedOrder yields [ErrInvalidOrderBy]. A
// limit or page that is out of range is clamped. The rules must have passed
// [Rules.MustValid].
func (r Rules[T]) New(limit, page int, orderBy string, desc bool) (Pager[T], error) {
	resolvedOrder, err := r.resolveOrder(orderBy)
	if err != nil {
		return Pager[T]{}, werr.Wrap(err)
	}

	return Pager[T]{
		limit:     r.normalizeLimit(limit),
		page:      normalizePage(page),
		orderBy:   resolvedOrder,
		orderDesc: desc,
	}, nil
}

// Default returns the Pager of a request that names nothing: the default
// limit, the first page and the default order, ascending. [Spec] resolves an
// empty sort to descending unless built with [AscendingDefault].
func (r Rules[T]) Default() Pager[T] {
	return Pager[T]{
		limit:     r.DefaultLimit,
		page:      1,
		orderBy:   r.DefaultOrder,
		orderDesc: false,
	}
}

// AllowedOrderAsString returns a comma-separated string listing all allowed
// sorting fields for pagination rules.
//
// Example: "id, created_at, name".
func (r Rules[T]) AllowedOrderAsString() string {
	values := make([]string, len(r.AllowedOrder))
	for index, value := range r.AllowedOrder {
		values[index] = string(value)
	}

	return strings.Join(values, ", ")
}

// resolveOrder returns DefaultOrder for an empty input and
// ErrInvalidOrderBy for a field outside AllowedOrder.
func (r Rules[T]) resolveOrder(orderBy string) (T, error) {
	if orderBy == "" {
		return r.DefaultOrder, nil
	}

	candidate := T(orderBy)
	if !slices.Contains(r.AllowedOrder, candidate) {
		var zero T

		return zero, ErrInvalidOrderBy
	}

	return candidate, nil
}

// normalizeLimit returns DefaultLimit for an input <= 0 and MaxLimit for an
// input above it.
func (r Rules[T]) normalizeLimit(limit int) uint64 {
	switch {
	case limit <= 0:
		return r.DefaultLimit
	case uint64(limit) > r.MaxLimit:
		return r.MaxLimit
	default:
		return uint64(limit)
	}
}

// normalizePage ensures that the page number is at least 1.
func normalizePage(page int) uint64 {
	if page <= 0 {
		return 1
	}

	return uint64(page)
}

// Pager is a validated pagination and sorting request: limit, page and order.
// It is separate from domain-level filters.
//
// A Pager comes from [Rules.New], [Rules.Default] or [Spec.Build]. The zero
// Pager is invalid: it has no limit and no order field, and [Pager.ToPagerSQL]
// and [Pager.ToPagerParams] panic on it rather than produce LIMIT 0.
type Pager[T ~string] struct {
	limit     uint64
	page      uint64
	orderBy   T
	orderDesc bool
}

// Limit returns the resolved number of items per page.
func (p Pager[T]) Limit() uint64 {
	return p.limit
}

// Page returns the resolved page number (1-based).
func (p Pager[T]) Page() uint64 {
	return p.page
}

// Offset returns the zero-based start index: (page-1) * limit.
//
// Page and limit are both request-controlled, so the product is
// overflow-checked: an unchecked one would wrap modulo 2^64 and answer an
// absurd page with real rows from an arbitrary position. On overflow, or past
// bigint (the range of a PostgreSQL OFFSET), the offset saturates at
// MaxInt64, so an absurd page gets the answer of any page past the end: an
// empty one.
func (p Pager[T]) Offset() uint64 {
	if p.page <= 1 {
		return 0
	}

	high, low := bits.Mul64(p.page-1, p.limit)
	if high != 0 || low > math.MaxInt64 {
		return math.MaxInt64
	}

	return low
}

// OrderBy returns the resolved order field.
func (p Pager[T]) OrderBy() T {
	return p.orderBy
}

// OrderDesc returns true if the Pager is sorted in descending order.
func (p Pager[T]) OrderDesc() bool {
	return p.orderDesc
}

// ToPagerSQL returns the SQL-facing view: what a repository's query takes. It
// panics on the zero Pager.
func (p Pager[T]) ToPagerSQL() PagerSQL {
	p.mustBeUsable()

	return newPagerSQL(p)
}

// ToPagerParams returns the params-facing view: what a list response carries
// back to the presentation layer. It panics on the zero Pager.
func (p Pager[T]) ToPagerParams() PagerParams {
	p.mustBeUsable()

	return newPagerParams(p)
}

func (p Pager[T]) mustBeUsable() {
	if p.limit == 0 {
		panic(
			"paging: the zero Pager is invalid; build it with Rules.New, Rules.Default or Spec.Build",
		)
	}
}
