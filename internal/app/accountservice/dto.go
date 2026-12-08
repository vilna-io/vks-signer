package accountservice

import (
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
// It carries no separate Total: view.PagerView is the RESOLVED page envelope and
// already holds the collection total (the encoder derives the page count from it
// and the limit), so a second field would be the same number twice.
type ListAndCountResp struct {
	Items []view.AccountView
	Pager view.PagerView
}
