package tron

import (
	"fmt"

	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"github.com/vilna-io/vks-core/chain"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// buildActionContract admits only bounded typed actions. owner is derived from
// the admitted account; payloads cannot supply owner or permission fields.
func buildActionContract(owner []byte, p chain.Params) (*core.Transaction_Contract, error) {
	message, kind, err := actionMessage(owner, p)
	if err != nil {
		return nil, err
	}
	parameter, err := anypb.New(message)
	if err != nil {
		return nil, fmt.Errorf("%w: encoding action contract: %w", chain.ErrIntentInvalid, err)
	}

	return &core.Transaction_Contract{
		Type: kind, Parameter: parameter, Provider: nil, ContractName: nil, PermissionId: 0,
	}, nil
}

func actionMessage(owner []byte, p chain.Params) (proto.Message, core.Transaction_Contract_ContractType, error) {
	switch v := p.(type) {
	case ContractCallParams:
		to, err := AddressBytes(v.To)
		if err != nil {
			return nil, 0, err
		}

		return &core.TriggerSmartContract{
			OwnerAddress: owner, ContractAddress: to, CallValue: v.Value, Data: v.Data,
			CallTokenValue: 0, TokenId: 0,
		}, core.Transaction_Contract_TriggerSmartContract, nil
	case TRC20TransferParams:
		message, err := tokenMessage(owner, v)

		return message, core.Transaction_Contract_TriggerSmartContract, err
	case AccountCreateParams:
		to, err := AddressBytes(v.To)
		if err != nil {
			return nil, 0, err
		}

		return &core.AccountCreateContract{
			OwnerAddress: owner, AccountAddress: to, Type: core.AccountType_Normal,
		}, core.Transaction_Contract_AccountCreateContract, nil
	case WithdrawUnstakedParams:
		return &core.WithdrawExpireUnfreezeContract{
			OwnerAddress: owner,
		}, core.Transaction_Contract_WithdrawExpireUnfreezeContract, nil
	default:
		return resourceMessage(owner, p)
	}
}

func tokenMessage(owner []byte, v TRC20TransferParams) (*core.TriggerSmartContract, error) {
	token, err := AddressBytes(v.Token)
	if err != nil {
		return nil, err
	}
	data, err := transferCalldata(v.To, v.Amount)
	if err != nil {
		return nil, err
	}

	return &core.TriggerSmartContract{
		OwnerAddress: owner, ContractAddress: token, Data: data, CallValue: 0, CallTokenValue: 0, TokenId: 0,
	}, nil
}

// resourceMessage checks resource values at the protobuf boundary too, so an
// additional internal caller cannot accidentally map an unknown value to zero.
func resourceMessage(owner []byte, p chain.Params) (proto.Message, core.Transaction_Contract_ContractType, error) {
	switch v := p.(type) {
	case StakeParams:
		resource, err := resourceCode(v.Resource)
		if err != nil {
			return nil, 0, err
		}

		return &core.FreezeBalanceV2Contract{
			OwnerAddress: owner, FrozenBalance: v.Amount, Resource: resource,
		}, core.Transaction_Contract_FreezeBalanceV2Contract, nil
	case DelegateResourceParams:
		return delegationMessage(owner, v)
	case UndelegateResourceParams:
		return undelegationMessage(owner, v)
	case UnstakeParams:
		resource, err := resourceCode(v.Resource)
		if err != nil {
			return nil, 0, err
		}

		return &core.UnfreezeBalanceV2Contract{
			OwnerAddress: owner, UnfreezeBalance: v.Amount, Resource: resource,
		}, core.Transaction_Contract_UnfreezeBalanceV2Contract, nil
	default:
		return nil, 0, fmt.Errorf("%w: contract params %T", chain.ErrParamsForeign, p)
	}
}

func delegationMessage(
	owner []byte,
	v DelegateResourceParams,
) (proto.Message, core.Transaction_Contract_ContractType, error) {
	to, err := AddressBytes(v.To)
	if err != nil {
		return nil, 0, err
	}
	resource, err := resourceCode(v.Resource)
	if err != nil {
		return nil, 0, err
	}

	return &core.DelegateResourceContract{
		OwnerAddress: owner, ReceiverAddress: to, Balance: v.Amount, Resource: resource, Lock: false, LockPeriod: 0,
	}, core.Transaction_Contract_DelegateResourceContract, nil
}

func undelegationMessage(
	owner []byte,
	v UndelegateResourceParams,
) (proto.Message, core.Transaction_Contract_ContractType, error) {
	to, err := AddressBytes(v.To)
	if err != nil {
		return nil, 0, err
	}
	resource, err := resourceCode(v.Resource)
	if err != nil {
		return nil, 0, err
	}

	return &core.UnDelegateResourceContract{
		OwnerAddress: owner, ReceiverAddress: to, Balance: v.Amount, Resource: resource,
	}, core.Transaction_Contract_UnDelegateResourceContract, nil
}

func resourceCode(resource Resource) (core.ResourceCode, error) {
	switch resource {
	case ResourceEnergy:
		return core.ResourceCode_ENERGY, nil
	case ResourceBandwidth:
		return core.ResourceCode_BANDWIDTH, nil
	default:
		return 0, fmt.Errorf("%w: unknown resource %q", chain.ErrIntentInvalid, resource)
	}
}

func actionReference(p chain.Params) (Reference, error) {
	switch v := p.(type) {
	case ContractCallParams:
		return v.Reference, nil
	case TRC20TransferParams:
		return v.Reference, nil
	case AccountCreateParams:
		return v.Reference, nil
	case StakeParams:
		return v.Reference, nil
	case DelegateResourceParams:
		return v.Reference, nil
	case UndelegateResourceParams:
		return v.Reference, nil
	case UnstakeParams:
		return v.Reference, nil
	case WithdrawUnstakedParams:
		return v.Reference, nil
	default:
		var empty Reference

		return empty, fmt.Errorf("%w: reference params %T", chain.ErrParamsForeign, p)
	}
}
