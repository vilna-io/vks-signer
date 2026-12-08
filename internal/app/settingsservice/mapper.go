package settingsservice

import (
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/view"
)

// RespMapper is the domain→view direction : pure projection,
// so no method here can fail.
//
// There is deliberately no DomainMapper. The one parse this service makes —
// settings.ParseName over the raw name — is a single call to the domain's own
// constructor inside the method that writes it, and lifting it onto an
// interface would put a seam between a write and the validation that is the
// first half of it.
type RespMapper interface {
	ToOneResp(value *domainsettings.Settings) OneResp
	ToGetResp(value *domainsettings.Settings) GetResp
}

type respMapper struct{}

func NewRespMapper() RespMapper { return &respMapper{} }

func (*respMapper) ToOneResp(value *domainsettings.Settings) OneResp {
	return OneResp{Item: view.ToSettingsView(value)}
}

// ToGetResp carries the never-written row through as a nil Item rather than a
// zero projection: an empty name and a zero ceiling would read as a settings
// resource that exists and says nothing, which is the one answer this row
// cannot produce.
func (*respMapper) ToGetResp(value *domainsettings.Settings) GetResp {
	if value == nil {
		return GetResp{Item: nil}
	}

	projected := view.ToSettingsView(value)

	return GetResp{Item: &projected}
}
