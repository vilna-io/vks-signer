package paging

// PagerSQL provides SQL-specific pagination and sorting information. It's
// designed to be used in repository layers where SQL queries are
// constructed.
type PagerSQL interface {
	// Limit returns the maximum number of records to retrieve.
	Limit() uint64
	// Offset returns the number of records to skip.
	// Calculated as (page - 1) * limit.
	Offset() uint64
	// OrderBy returns the field name used for ordering (without SQL formatting).
	OrderBy() string
	// Desc returns true if sorting direction is descending.
	Desc() bool
}

// pagerSQL implements PagerSQL.
type pagerSQL struct {
	limit   uint64
	offset  uint64
	orderBy string
	desc    bool
}

var _ PagerSQL = (*pagerSQL)(nil)

// newPagerSQL creates a new PagerSQL implementation from a Pager. It
// pre-calculates offset and carries the resolved order field.
func newPagerSQL[T ~string](pager Pager[T]) PagerSQL {
	return &pagerSQL{
		limit: pager.limit, offset: pager.Offset(), orderBy: string(pager.orderBy), desc: pager.orderDesc,
	}
}

func (p *pagerSQL) Limit() uint64 {
	return p.limit
}

func (p *pagerSQL) Offset() uint64 {
	return p.offset
}

func (p *pagerSQL) OrderBy() string {
	return p.orderBy
}

func (p *pagerSQL) Desc() bool {
	return p.desc
}
