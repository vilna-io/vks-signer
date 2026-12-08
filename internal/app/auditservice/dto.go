package auditservice

import (
	"github.com/vilna-io/vks-signer/internal/view"
)

// ListDTO is the audit-event page request. It carries no Filter: the chain is
// this signer's own, published whole and in one order, so there is nothing a
// caller narrows it by — and a Filter that was always empty would claim a
// shape this collection does not have.
type ListDTO struct {
	Pagination Pagination
}

// ListAndCountResp is one page of the append-only chain.
//
// It carries no separate Total: view.Pager is the RESOLVED page envelope and
// already holds the collection total and the page count derived from it, so a
// second field would be the same number twice.
type ListAndCountResp struct {
	Items []view.AuditEventView
	Pager view.PagerView
}
