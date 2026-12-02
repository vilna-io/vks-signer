package tron

import (
	"fmt"
	"slices"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// TransferParams carries the native TRX transfer facts. Its original untagged
// positional payload and admission behavior are preserved: encoding does not
// validate transfer fields; the signing rebuild enforces their eligibility.
type TransferParams struct {
	To               string // Base58Check, 21 bytes with the 0x41 prefix
	Amount           uint64 // the transfer amount in sun
	RefBlockBytes    []byte // the referenced block's 2-byte height tail
	RefBlockHash     []byte // the referenced block's 8-byte hash tail
	TimestampUnixMs  int64  // ms
	ExpirationUnixMs int64  // ms; TimestampUnixMs < this <= TimestampUnixMs + MaxExpiration
}

// Family reports the family these params belong to.
func (TransferParams) Family() protocol.Family { return protocol.FamilyTron }

// Kind reports the native transfer action.
func (TransferParams) Kind() protocol.IntentKind { return ActionTransfer.Kind() }

// Form reports the shape Assemble will eventually hand back for an intent
// built from these params: always FormTransaction. Tron has no ingredient
// form -- every prepared plan signs a
// broadcast-ready transaction, never a codec a sponsor's envelope consumes.
func (TransferParams) Form() chain.Form { return chain.FormTransaction }

// NewIntent admits family, kind, concrete ownership and network in that order,
// then encodes the family payload. New tagged actions validate their static
// numeric, resource and reference shape; native transfer keeps its original
// encoding behavior. Signing admission derives the owner independently.
func NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	if chain.NilParams(p) || p.Family() != protocol.FamilyTron {
		return chain.Intent{}, fmt.Errorf("%w: this family builds intents only from its own params, got %T",
			chain.ErrParamsForeign, p)
	}

	if !slices.Contains((Family{}).Actions(), p.Kind()) {
		return chain.Intent{}, fmt.Errorf("%w: %q is not a kind this family declares in Actions()",
			chain.ErrKindUnsupported, p.Kind())
	}

	if !ownsActionParams(p) {
		return chain.Intent{}, fmt.Errorf(
			"%w: kind %q requires its own concrete params, got %T",
			chain.ErrParamsForeign,
			p.Kind(),
			p,
		)
	}

	networks, ok := (Family{}).Networks(protocol.AddressFormatTron)
	if !ok || !networks.Contains(chainGID) {
		return chain.Intent{}, fmt.Errorf("%w: %q is not a chain id a Tron account may be used on",
			chain.ErrChainGIDUnsupported, chainGID)
	}

	payload, err := encodeActionParams(p)
	if err != nil {
		return chain.Intent{}, err
	}

	return chain.Intent{
		ChainGID: chainGID,
		Kind:     p.Kind(),
		Payload:  payload,
	}, nil
}

func ownsActionParams(p chain.Params) bool {
	switch p.(type) {
	case TransferParams, TRC20TransferParams, ContractCallParams, AccountCreateParams, StakeParams,
		DelegateResourceParams, UndelegateResourceParams, UnstakeParams, WithdrawUnstakedParams:
		return true
	default:
		return false
	}
}
