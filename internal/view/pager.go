package view

import "github.com/vilna-io/vks-signer/pkg/gokit/paging"

// Pager is the pagination envelope a list response carries. Every field is
// what the application RESOLVED, never what the caller asked for: a limit
// above the service maximum is clamped rather than refused, and an absent
// sort resolves to the collection's default, so the caller has to be told
// which page it actually received.
type Pager struct {
	Limit      int64
	Page       int64
	OrderBy    string
	Desc       bool
	Total      int64
	TotalPages int64
}

// NewPager renders the resolved page alongside the collection's total.
func NewPager(params paging.PagerParams, total int64) Pager {
	return Pager{
		Limit:      int64(params.Limit()),
		Page:       int64(params.Page()),
		OrderBy:    params.OrderBy(),
		Desc:       params.Desc(),
		Total:      total,
		TotalPages: int64(params.TotalPages(total)),
	}
}
