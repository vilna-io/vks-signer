package audit_service

import (
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/view"
	"github.com/vilna-io/vks-signer/pkg/gokit/mix"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

// RespMapper is the domain→view direction : pure projection,
// so no method here can fail. It exposes only what Service calls, which on
// this read-only surface is the one page shape.
//
// There is deliberately no DomainMapper. This service parses nothing: the page
// request carries no filter, and the append surface takes values its callers
// already hold as domain types.
type RespMapper interface {
	ToListAndCountResp(events []*audit.Event, pager paging.PagerParams, total int64) ListAndCountResp
}

type respMapper struct{}

func NewRespMapper() RespMapper { return &respMapper{} }

func (*respMapper) ToListAndCountResp(
	events []*audit.Event,
	pager paging.PagerParams,
	total int64,
) ListAndCountResp {
	return ListAndCountResp{
		Items: mix.SliceConvert(events, view.NewAuditEvent),
		Pager: view.NewPager(pager, total),
	}
}
