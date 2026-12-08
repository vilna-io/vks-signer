package encode

import (
	"github.com/gokern/paging"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ToPager renders the resolved page envelope every list response carries. The
// page count is the contract's own arithmetic over the resolved limit, so a
// clamped limit divides the total and an empty collection is page 1 of 1.
func ToPager(value view.PagerView) oas.Pager {
	return oas.Pager{
		Limit:      value.Limit,
		Page:       value.Page,
		OrderBy:    value.OrderBy,
		Desc:       value.Desc,
		Total:      value.Total,
		TotalPages: int64(paging.TotalPages(value.Total, uint64(value.Limit))),
	}
}
