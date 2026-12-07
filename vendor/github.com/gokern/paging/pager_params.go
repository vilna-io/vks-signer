package paging

// PagerParams provides access to pagination parameters for the presentation
// layer. It abstracts pagination information without exposing SQL-specific
// details — useful for response metadata.
type PagerParams interface {
	// Limit returns the number of items per page.
	Limit() uint64
	// Page returns the current page number (1-based).
	Page() uint64
	// OrderBy returns the field name used for ordering (without SQL formatting).
	OrderBy() string
	// Desc returns true if sorting is descending, false for ascending.
	Desc() bool
	// TotalPages returns the number of pages for a total item count; see
	// [TotalPages].
	TotalPages(total int64) int
}

// pagerParams implements PagerParams.
type pagerParams struct {
	limit   uint64
	page    uint64
	orderBy string
	desc    bool
}

var _ PagerParams = (*pagerParams)(nil)

func newPagerParams[T ~string](pager Pager[T]) PagerParams {
	return &pagerParams{
		limit:   pager.limit,
		page:    pager.page,
		orderBy: string(pager.orderBy),
		desc:    pager.orderDesc,
	}
}

func (p *pagerParams) Limit() uint64 {
	return p.limit
}

func (p *pagerParams) Page() uint64 {
	return p.page
}

func (p *pagerParams) OrderBy() string {
	return p.orderBy
}

func (p *pagerParams) Desc() bool {
	return p.desc
}

func (p *pagerParams) TotalPages(total int64) int {
	return TotalPages(total, p.limit)
}
