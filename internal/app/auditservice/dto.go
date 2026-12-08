package auditservice

import (
	"github.com/gokern/paging"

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
// Pager is the RESOLVED page (a limit above the service maximum is clamped, an
// absent sort resolves to the collection's default) and Total counts the whole
// collection; the encoder derives the page count from the two.
type ListAndCountResp struct {
	Items []view.AuditEventView
	Pager paging.PagerParams
	Total int
}
