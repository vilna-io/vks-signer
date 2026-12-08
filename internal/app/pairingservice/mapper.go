package pairingservice

import (
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/view"
)

// RespMapper projects domain values into views without fallible conversions.
// Token parsing stays package-local because it produces a secret credential
// holder, not an exported domain value.
type RespMapper interface {
	ToGetResp(state pairing.State, committed *pairing.HubPairing) GetResp
	ToPendingResp(pending *pairing.PendingEnrollment) PendingResp
	ToBeginResp(pending *pairing.PendingEnrollment) BeginResp
	ToConfirmResp(committed *pairing.HubPairing) ConfirmResp
}

type respMapper struct{}

func NewRespMapper() RespMapper { return &respMapper{} }

// ToGetResp carries an unpaired signer through as a nil Committed rather than
// a zero projection: the state says which of the two it is, and a zero
// HubPairing would read as a Hub with no identity.
func (*respMapper) ToGetResp(state pairing.State, committed *pairing.HubPairing) GetResp {
	if committed == nil {
		return GetResp{State: state, Committed: nil}
	}

	projected := view.ToHubPairingView(committed)

	return GetResp{State: state, Committed: &projected}
}

func (*respMapper) ToPendingResp(pending *pairing.PendingEnrollment) PendingResp {
	if pending == nil {
		return PendingResp{Item: nil}
	}

	projected := view.ToPendingHubPairingView(pending)

	return PendingResp{Item: &projected}
}

func (*respMapper) ToBeginResp(pending *pairing.PendingEnrollment) BeginResp {
	return BeginResp{Item: view.ToPendingHubPairingView(pending)}
}

func (*respMapper) ToConfirmResp(committed *pairing.HubPairing) ConfirmResp {
	return ConfirmResp{Item: view.ToHubPairingView(committed)}
}
