package decode

import (
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

// PageQuery is the shared shape of every list query. The three parameters are
// the same on all four collections, and ogen has already applied the
// contract's defaults, so what arrives here is always a resolved page request.
type PageQuery struct {
	SortBy paging.SortField
	Limit  int
	Page   int
}

// ToPageQuery reads one collection's page parameters. Which sort words a
// collection admits is the contract's own enum and the application's own
// spec; what crosses here is the string, unvalidated, because the service is
// what refuses a sort it does not serve.
func ToPageQuery(limit oas.OptInt32, page oas.OptInt32, sort string) PageQuery {
	return PageQuery{
		SortBy: paging.SortField(sort),
		Limit:  int(limit.Or(0)),
		Page:   int(page.Or(0)),
	}
}
