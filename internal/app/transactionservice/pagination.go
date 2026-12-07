package transactionservice

import (
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The list defaults of the signer's collections: a request that names no page
// size gets 30, and a larger one is clamped to 100.
const (
	defaultLimit = 30
	maxLimit     = 100
)

var listSpec = paging.NewSpec(
	paging.Rules[transactiondomain.OrderBy]{
		DefaultLimit: defaultLimit,
		MaxLimit:     maxLimit,
		DefaultOrder: transactiondomain.OrderByReceivedAt,
		AllowedOrder: transactiondomain.OrderByValues(),
	},
	func(field, allowed string) error {
		return werr.Wrapf(
			errorz.TransactionSortInvalid,
			"transaction sort field %q is invalid; allowed: %s",
			field,
			allowed,
		)
	},
)

// Pagination is the transaction list request this service accepts.
type Pagination paging.Pagination

func (p Pagination) Build() (paging.Pager[transactiondomain.OrderBy], error) {
	return werr.Wrap2(listSpec.Build(paging.Pagination(p)))
}
