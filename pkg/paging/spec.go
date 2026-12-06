package paging

import "fmt"

const (
	// DefaultLimit is the page size a request that names none receives.
	DefaultLimit = 30
	// MaxLimit is the ceiling a larger requested page size is clamped to.
	MaxLimit = 100
)

// Pagination is the raw list request as a transport hands it over: a sort
// field that may carry a leading '-' for descending, and a limit and page
// that may be absent, zero or negative.
type Pagination struct {
	SortBy SortField
	Limit  int
	Page   int
}

// Spec binds one collection's sort vocabulary to the refusal its service
// answers with.
//
// It exists because four application services used to write out the same
// file each. Every one declared the same limits, the same "empty sort means
// the default, newest first" fallback, the same validate-then-resolve order
// and the same refusal sentence, differing only in a domain enum, an errorz
// sentinel and a noun. Four copies of one rule is four places a correction
// has to land, and the order inside Build is exactly the kind of correction
// that lands in one and is forgotten in three: SortField.Validate runs BEFORE
// the fallback, so a syntactically broken sort is refused rather than
// silently replaced by the default.
//
// Build it once per service, at package scope: NewSpec panics on an unusable
// spec — an inconsistent rule set, no subject or no sentinel — so a mistake
// is a startup failure rather than a refusal at the first request.
type Spec[T ~string] struct {
	rules    Rules[T]
	fallback SortField
	subject  string
	sentinel error
}

// NewSpec fixes the sort vocabulary, the default order and the sentinel every
// refusal of this collection wraps. subject is the noun the refusal names.
//
// This package cannot import a service's own error registry, so the sentinel
// travels as a parameter rather than a lookup: NewSpec never guesses which
// classification a caller wants. A nil sentinel is the costly half — refuse
// would wrap nothing, the caller's errors.Is would not recognize the refusal,
// and a list request with a bad sort field would be answered 500 where the
// contract says 400 — so both misuses panic here rather than surface as a
// wrong status at request height, exactly as MustValid already does for the
// rules it cannot see.
func NewSpec[T ~string](subject string, defaultOrder T, allowed []T, sentinel error) Spec[T] {
	if subject == "" {
		panic("paging: a spec needs the noun its refusals name")
	}

	if sentinel == nil {
		panic("paging: a spec needs the sentinel its refusals wrap")
	}

	return Spec[T]{
		rules: Rules[T]{
			MaxLimit:     MaxLimit,
			DefaultLimit: DefaultLimit,
			DefaultOrder: defaultOrder,
			AllowedOrder: allowed,
		}.MustValid(),
		fallback: SortField("-" + string(defaultOrder)),
		subject:  subject,
		sentinel: sentinel,
	}
}

// Build resolves a raw request into a pager, or refuses it with this
// collection's own sentinel.
//
// A refusal never carries ErrInvalidOrderBy outward: this package's own
// sentinel is a detail of how the order was resolved, while the service's own
// is what a transport maps to a status.
func (s Spec[T]) Build(request Pagination) (Pager[T], error) {
	err := request.SortBy.Validate()
	if err != nil {
		return Pager[T]{}, s.refuse(request.SortBy.Field())
	}

	sortBy := request.SortBy
	if sortBy == "" {
		sortBy = s.fallback
	}

	pager, err := s.rules.New(request.Limit, request.Page, sortBy.Field(), sortBy.Desc())
	if err != nil {
		return pager, s.refuse(sortBy.Field())
	}

	return pager, nil
}

func (s Spec[T]) refuse(field string) error {
	return fmt.Errorf(
		"%s sort field %q is invalid; allowed: %s: %w",
		s.subject, field, s.rules.AllowedOrderAsString(), s.sentinel,
	)
}
