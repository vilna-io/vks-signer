package paging

import "strings"

// PagerSQL provides SQL-specific pagination and sorting information for the
// repository layer.
type PagerSQL interface {
	// Limit returns the maximum number of records to retrieve. It is at
	// least 1.
	Limit() uint64

	// Offset returns the number of records to skip: (page - 1) * limit,
	// saturating at MaxInt64.
	Offset() uint64

	// Field returns the allowlisted order field as a bare name, without
	// direction or tiebreaks, for queries that select the order by name.
	Field() string

	// OrderBy returns a formatted ORDER BY list (e.g. "name ASC",
	// "created_at DESC"). Each tiebreak column is appended with the same
	// direction ("created_at DESC, invoices.id DESC"); pass a unique column
	// so equal-key rows keep a total order and LIMIT/OFFSET pages stay
	// deterministic. The order field is an allowlisted value, but tiebreak
	// columns are written into the result verbatim: they must be
	// program-owned identifiers, never request input. Tiebreaks apply even
	// when the order field is empty.
	OrderBy(tiebreak ...string) string

	// Desc returns true if sorting direction is descending.
	Desc() bool

	// Asc returns true if sorting direction is ascending.
	Asc() bool
}

// pagerSQL implements PagerSQL. It keeps the order field raw so OrderBy can
// stamp the direction onto the field and every tiebreak column in one place.
type pagerSQL struct {
	limit   uint64
	offset  uint64
	orderBy string
	desc    bool
}

var _ PagerSQL = (*pagerSQL)(nil)

func newPagerSQL[T ~string](pager Pager[T]) PagerSQL {
	return &pagerSQL{
		limit:   pager.limit,
		offset:  pager.Offset(),
		orderBy: string(pager.orderBy),
		desc:    pager.orderDesc,
	}
}

func (p *pagerSQL) Limit() uint64 {
	return p.limit
}

func (p *pagerSQL) Offset() uint64 {
	return p.offset
}

func (p *pagerSQL) Field() string {
	return p.orderBy
}

func (p *pagerSQL) OrderBy(tiebreak ...string) string {
	columns := make([]string, 0, 1+len(tiebreak))
	if p.orderBy != "" {
		columns = append(columns, p.orderBy)
	}

	columns = append(columns, tiebreak...)
	if len(columns) == 0 {
		return ""
	}

	direction := " ASC"
	if p.desc {
		direction = " DESC"
	}

	for index, column := range columns {
		columns[index] = column + direction
	}

	return strings.Join(columns, ", ")
}

func (p *pagerSQL) Desc() bool {
	return p.desc
}

func (p *pagerSQL) Asc() bool {
	return !p.desc
}
