package account_service

import (
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

var listSpec = paging.NewSpec(
	"account", account.OrderByCreatedAt, account.OrderByValues(), errorz.AccountSortInvalid,
)

// Pagination is the account list request this service accepts.
type Pagination paging.Pagination

func (p Pagination) Build() (paging.Pager[account.OrderBy], error) {
	return listSpec.Build(paging.Pagination(p))
}
