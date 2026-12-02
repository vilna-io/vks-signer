package account_service

import (
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/view"
	"github.com/vilna-io/vks-signer/pkg/gokit/mix"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

// RespMapper is the domain→view direction: pure projection,
// so no method here can fail. It exposes only what Service calls.
//
// There is deliberately no DomainMapper. Nothing on the manager's surface
// parses untrusted input into a domain value — the page request carries no
// filter, and a read by id arrives already typed (ids.AccountID), the
// conversion done at the transport door before Find ever sees it.
// The one untrusted input
// this package does parse is the Hub's account manifest, and that parse is the
// admission's own gate rather than a mapper's (admit.go).
type RespMapper interface {
	ToOneResp(entity *account.Account) OneResp
	ToListAndCountResp(entities []*account.Account, pager paging.PagerParams, total int64) ListAndCountResp
}

type respMapper struct{}

func NewRespMapper() RespMapper { return &respMapper{} }

func (*respMapper) ToOneResp(entity *account.Account) OneResp {
	return OneResp{Item: view.NewAccount(entity)}
}

func (*respMapper) ToListAndCountResp(
	entities []*account.Account,
	pager paging.PagerParams,
	total int64,
) ListAndCountResp {
	return ListAndCountResp{
		Items: mix.SliceConvert(entities, view.NewAccount),
		Pager: view.NewPager(pager, total),
	}
}
