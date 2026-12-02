package paging

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strings"
)

// ErrInvalidOrderBy is returned when an order field is not allowed.
var ErrInvalidOrderBy = errors.New("invalid order field")

// Rules defines the configuration for creating a paginated and sortable Pager.
// It specifies defaults, limits, and allowed order fields. Every field is
// mandatory: MustValid rejects a zero MaxLimit (there is no "unlimited" mode),
// a DefaultLimit outside (0, MaxLimit], and an empty or inconsistent
// AllowedOrder.
type Rules[T ~string] struct {
	MaxLimit     uint64 // Maximum allowed limit per page
	DefaultLimit uint64 // Default limit used if a non-positive limit is provided
	DefaultOrder T      // Default order field if none is specified
	AllowedOrder []T    // Allowed order fields; the closed allowlist New validates against
}

// MustValid validates the Rules configuration and panics if it is invalid. It
// checks that AllowedOrder is not empty, DefaultOrder is in AllowedOrder,
// MaxLimit is set, and DefaultLimit lies in (0, MaxLimit]. Returns Rules for
// chaining. The last two checks exist because both misconfigurations are
// silently permissive otherwise: a zero MaxLimit would disable the cap
// entirely, and a DefaultLimit above MaxLimit would let the absent-limit path
// exceed the declared maximum — the swapped-constants bug this guard exists
// to make unreachable.
func (r Rules[T]) MustValid() Rules[T] {
	if len(r.AllowedOrder) == 0 {
		panic("paging: AllowedOrder must not be empty")
	}
	if !slices.Contains(r.AllowedOrder, r.DefaultOrder) {
		panic(fmt.Sprintf("paging: DefaultOrder %q is not in AllowedOrder", r.DefaultOrder))
	}
	if r.MaxLimit == 0 {
		panic("paging: MaxLimit must be greater than zero")
	}
	if r.DefaultLimit == 0 || r.DefaultLimit > r.MaxLimit {
		panic(fmt.Sprintf("paging: DefaultLimit %d must be in (0, MaxLimit=%d]", r.DefaultLimit, r.MaxLimit))
	}

	return r
}

// New creates a new Pager instance applying defaults and validating the order
// field. If orderBy is empty, DefaultOrder is used. Returns ErrInvalidOrderBy
// if the field is not allowed.
func (r Rules[T]) New(limit, page int, orderBy string, desc bool) (Pager[T], error) {
	resolvedOrder, err := r.resolveOrder(orderBy)
	if err != nil {
		return Pager[T]{}, err
	}

	return Pager[T]{
		limit:     r.normalizeLimit(limit),
		page:      normalizePage(page),
		orderBy:   resolvedOrder,
		orderDesc: desc,
	}, nil
}

// resolveOrder determines the valid order field based on the provided string.
// Returns DefaultOrder if the input is empty. Returns ErrInvalidOrderBy if the
// field is not allowed.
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

// normalizeLimit applies default and maximum constraints to the provided
// limit. Returns DefaultLimit if the input is <= 0, or MaxLimit if the input
// exceeds it.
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

// Pager represents pagination and sorting parameters for a query. It is
// separate from domain-level filters and only handles limit, page, and order.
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

// Offset calculates the zero-based start index for queries, based on the
// current page and limit.
//
// The multiplication is overflow-checked: page and limit are both
// request-controlled, and an unchecked product would wrap modulo 2^64 — an
// absurd page silently answering with real rows from an arbitrary position.
// On overflow (or past bigint, which Postgres's OFFSET is) the offset clamps
// to MaxInt64, so an absurd page gets the same honest answer as any page
// past the end: an empty one. Normalization, not rejection — the same
// posture normalizeLimit and normalizePage already take.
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

// ToPagerSQL returns the SQL-facing view: what a repository's SelectAll takes.
func (p Pager[T]) ToPagerSQL() PagerSQL {
	return newPagerSQL(p)
}

// ToPagerParams returns the params-facing view: what a ListResp/
// ListAndCountResp carries back to the presentation layer.
func (p Pager[T]) ToPagerParams() PagerParams {
	return newPagerParams(p)
}
