package tron

import (
	"fmt"
	"slices"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// DecodeParams recovers owned typed parameters from an intent without an account
// or signing eligibility checks. It does not determine whether an intent is signable.
func DecodeParams(i chain.Intent) (chain.Params, error) {
	networks, ok := (Family{}).Networks(protocol.AddressFormatTron)
	if !ok || !networks.Contains(i.ChainGID) {
		return nil, fmt.Errorf("%w: %q is not a Tron network", chain.ErrChainGIDUnsupported, i.ChainGID)
	}
	if !slices.Contains((Family{}).Actions(), i.Kind) {
		return nil, fmt.Errorf("%w: %q", chain.ErrKindUnsupported, i.Kind)
	}

	return decodeActionParams(i.Kind, i.Payload)
}
