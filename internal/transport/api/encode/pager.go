package encode

import (
	"github.com/gokern/paging"
	"github.com/vilna-io/vks-openapi/signer/oas"
)

// ToPager renders the resolved page every list response carries. The page
// count is the contract's own arithmetic over the resolved limit, so a clamped
// limit divides the total and an empty collection is page 1 of 1.
func ToPager(params paging.PagerParams, total int) oas.Pager {
	return oas.Pager{
		Limit:      int64(params.Limit()),
		Page:       int64(params.Page()),
		OrderBy:    params.OrderBy(),
		Desc:       params.Desc(),
		Total:      int64(total),
		TotalPages: int64(paging.TotalPages(int64(total), params.Limit())),
	}
}
