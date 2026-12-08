package transactionservice

import (
	"github.com/gokern/paging"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/view"
)

// Filter carries raw OR state values; an empty slice selects all transactions.
type Filter struct{ States []string }

// ListDTO is the transaction page request.
type ListDTO struct {
	Filter     Filter
	Pagination Pagination
}

// DecideDTO is the manager's verdict on one transaction. Both fields are raw:
// the identifier as the uuid the route published, the verdict as the word the
// route fixed, each parsed on this side of the boundary.
//
// The raw uuid here and the typed ids.IntentID on Find are not an
// inconsistency. A DTO carries what an untrusted caller sent and nothing else;
// a bare lookup parameter is the one place this product
// overrides that, because two identifier KINDS must not be interchangeable at
// a service's door (internal/domain/ids/typed_boundaries_test.go). Decide
// reads its identifier out of a struct that also carries an unparsed verdict,
// so the parse of both belongs to the same step.
type DecideDTO struct {
	TransactionID uuid.UUID
	Decision      string
}

// OneResp carries no References field: a transaction view composes nothing
// from another aggregate — the family's typed view, its digests and the form
// its result will take are all stored on the row itself.
type OneResp struct {
	Item view.TransactionView
}

// FindResp and DecideResp share OneResp's exact shape through aliases:
// both answer with this signer's own row, and each operation
// keeps its own name on the signature.
type (
	FindResp   = OneResp
	DecideResp = OneResp
)

// ListAndCountResp is one page of the collection.
//
// Pager is the RESOLVED page (a limit above the service maximum is clamped, an
// absent sort resolves to the collection's default) and Total counts the whole
// collection; the encoder derives the page count from the two.
type ListAndCountResp struct {
	Items []view.TransactionView
	Pager paging.PagerParams
	Total int
}
