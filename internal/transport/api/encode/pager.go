package encode

import (
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ToPager renders the resolved page envelope every list response carries.
func ToPager(value view.Pager) oas.Pager {
	return oas.Pager{
		Limit:      value.Limit,
		Page:       value.Page,
		OrderBy:    value.OrderBy,
		Desc:       value.Desc,
		Total:      value.Total,
		TotalPages: value.TotalPages,
	}
}
