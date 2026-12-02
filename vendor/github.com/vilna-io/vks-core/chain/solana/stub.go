// Package solana provides explicit refusals for unsupported Solana operations.
// It serves no network, address format or action, preventing account creation
// from admitting a format for which address derivation is unavailable.
package solana

import (
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Family is a non-nil chain.Set member that rejects unsupported operations.
type Family struct{}

func (Family) ID() protocol.Family { return protocol.FamilySolana }

// Actions returns nil because no Solana actions are supported.
func (Family) Actions() []protocol.IntentKind { return nil }

func (Family) Networks(protocol.AddressFormat) (chain.NetworkSet, bool) {
	return chain.NetworkSet{Namespace: "", References: nil}, false
}

func (Family) DeriveAddress(chain.Account) (string, error) {
	return "", chain.ErrUnsupportedAddressFormat
}

// NewIntent rejects every params value, including nil.
func (Family) NewIntent(string, chain.Params) (chain.Intent, error) {
	return chain.Intent{}, chain.ErrParamsForeign
}

func (Family) Deadline(chain.Intent, int64) (int64, bool) { return 0, false }

func (Family) Prepare(chain.Account, chain.Intent) (chain.SigningPlan, error) {
	return chain.SigningPlan{}, chain.ErrKindUnsupported
}

func (Family) View(chain.Account, chain.Intent) (chain.View, error) {
	return chain.View{}, chain.ErrKindUnsupported
}

func (Family) Assemble(chain.Intent, chain.SigningPlan, []chain.Signature) (chain.Assembled, error) {
	return chain.Assembled{}, chain.ErrKindUnsupported
}

func (Family) DecodeParams(chain.Intent) (chain.Params, error) { return nil, chain.ErrKindUnsupported }
