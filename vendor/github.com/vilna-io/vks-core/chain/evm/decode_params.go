package evm

import (
	"fmt"
	"slices"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// DecodeParams recovers owned typed parameters from an intent without an account
// or signing eligibility checks. It does not determine whether an intent is signable.
func DecodeParams(i chain.Intent) (chain.Params, error) {
	networks, ok := (Family{}).Networks(protocol.AddressFormatEVM)
	if !ok || !networks.Contains(i.ChainGID) {
		return nil, fmt.Errorf("%w: %q is not an EVM network", chain.ErrChainGIDUnsupported, i.ChainGID)
	}
	if !slices.Contains((Family{}).Actions(), i.Kind) {
		return nil, fmt.Errorf("%w: %q", chain.ErrKindUnsupported, i.Kind)
	}
	chainID, err := chainIDOf(i.ChainGID)
	if err != nil {
		return nil, err
	}
	t, err := DecodeIntent(i.Payload)
	if err != nil {
		return nil, err
	}
	if t.ChainID != chainID || t.Action.Kind() != i.Kind {
		return nil, fmt.Errorf("%w: wrapper and payload chain/action disagree", chain.ErrIntentInvalid)
	}
	err = checkParamsShape(t)
	if err != nil {
		return nil, err
	}

	return paramsFromIntent(t)
}

// paramsFromIntent reverses the field mapping after structural validation.
func paramsFromIntent(t TxIntent) (chain.Params, error) {
	switch t.Action {
	case ActionContractCall:
		return ContractCallParams{To: t.To, Value: t.Value, Data: t.Data, Payment: t.Payment}, nil
	case ActionTransfer:
		return TransferParams{To: t.To, Value: t.Value, Payment: t.Payment}, nil
	case ActionERC20Transfer:
		return ERC20TransferParams{Token: t.Token, To: t.To, Amount: t.Amount, Payment: t.Payment}, nil
	case ActionERC20Approve:
		return ERC20ApproveParams{Token: t.Token, Spender: t.Spender, Amount: t.Amount, Payment: t.Payment}, nil
	case ActionDelegation:
		return DelegationParams{AccountNonce: t.AccountNonce}, nil
	case ActionSponsorEnvelope, ActionSponsorDelegation:
		return paramsFromEnvelopeIntent(t)
	default:
		return nil, errActionNotImplemented(t.Action)
	}
}

// paramsFromEnvelopeIntent preserves the envelope account and exact ingredient bytes.
func paramsFromEnvelopeIntent(t TxIntent) (chain.Params, error) {
	if t.Payment.Self == nil {
		return nil, fmt.Errorf("%w: sponsor envelopes require self payment", chain.ErrIntentInvalid)
	}
	if t.Action == ActionSponsorEnvelope {
		return SponsorEnvelopeParams{To: t.To, Ingredient: slices.Clone(t.Ingredient), Payment: *t.Payment.Self}, nil
	}

	return SponsorDelegationParams{To: t.To, Ingredient: slices.Clone(t.Ingredient), Payment: *t.Payment.Self}, nil
}
