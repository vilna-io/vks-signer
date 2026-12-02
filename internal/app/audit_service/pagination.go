package audit_service

import (
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

var listSpec = paging.NewSpec(
	"audit", audit.OrderByCreatedAt, audit.OrderByValues(), errorz.AuditSortInvalid,
)

// Pagination is the audit-event list request this service accepts.
type Pagination paging.Pagination

func (p Pagination) Build() (paging.Pager[audit.OrderBy], error) {
	return listSpec.Build(paging.Pagination(p))
}
