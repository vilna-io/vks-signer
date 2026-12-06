package auditservice

import (
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The list defaults of the signer's collections: a request that names no page
// size gets 30, and a larger one is clamped to 100.
const (
	defaultLimit = 30
	maxLimit     = 100
)

var listSpec = paging.NewSpec(
	paging.Rules[audit.OrderBy]{
		DefaultLimit: defaultLimit,
		MaxLimit:     maxLimit,
		DefaultOrder: audit.OrderByCreatedAt,
		AllowedOrder: audit.OrderByValues(),
	},
	func(field, allowed string) error {
		return werr.Wrapf(errorz.AuditSortInvalid, "audit sort field %q is invalid; allowed: %s", field, allowed)
	},
)

// Pagination is the audit-event list request this service accepts.
type Pagination paging.Pagination

func (p Pagination) Build() (paging.Pager[audit.OrderBy], error) {
	return werr.Wrap2(listSpec.Build(paging.Pagination(p)))
}
