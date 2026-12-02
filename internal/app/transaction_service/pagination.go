package transaction_service

import (
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

var listSpec = paging.NewSpec(
	"transaction", transactiondomain.OrderByReceivedAt, transactiondomain.OrderByValues(),
	errorz.TransactionSortInvalid,
)

// Pagination is the transaction list request this service accepts.
type Pagination paging.Pagination

func (p Pagination) Build() (paging.Pager[transactiondomain.OrderBy], error) {
	return listSpec.Build(paging.Pagination(p))
}
