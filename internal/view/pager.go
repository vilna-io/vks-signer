package view

import "github.com/gokern/paging"

// PagerView is the pagination envelope a list response carries. Every field is
// what the application RESOLVED, never what the caller asked for: a limit
// above the service maximum is clamped rather than refused, and an absent
// sort resolves to the collection's default, so the caller has to be told
// which page it actually received.
type PagerView struct {
	Limit   int64
	Page    int64
	OrderBy string
	Desc    bool
	Total   int64
}

// NewPager renders the resolved page alongside the collection's total.
func NewPager(params paging.PagerParams, total int64) PagerView {
	return PagerView{
		Limit:   int64(params.Limit()),
		Page:    int64(params.Page()),
		OrderBy: params.OrderBy(),
		Desc:    params.Desc(),
		Total:   total,
	}
}
