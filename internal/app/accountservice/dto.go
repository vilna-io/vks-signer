package accountservice

import (
	"github.com/gokern/paging"

	"github.com/vilna-io/vks-signer/internal/view"
)

// ListDTO is the account page request. It carries no Filter: this surface
// publishes every account this signer holds shares for, across every accepted
// vault, and a Filter that was always empty would claim a shape the collection
// does not have.
type ListDTO struct {
	Pagination Pagination
}

// OneResp carries no References field: an account view composes nothing from
// another aggregate — its manifest axes are stored on the row itself

type OneResp struct {
	Item view.AccountView
}

// FindResp shares OneResp's exact shape through an alias.
type FindResp = OneResp

// ListAndCountResp is one page of the collection.
//
// Pager is the RESOLVED page (a limit above the service maximum is clamped, an
// absent sort resolves to the collection's default) and Total counts the whole
// collection; the encoder derives the page count from the two.
type ListAndCountResp struct {
	Items []view.AccountView
	Pager paging.PagerParams
	Total int
}
