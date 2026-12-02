package tron

import (
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Reference carries the block anchor and signed transaction window.
type Reference struct {
	RefBlockBytes    []byte
	RefBlockHash     []byte
	TimestampUnixMs  int64
	ExpirationUnixMs int64
}

// Resource identifies an allowed Stake 2.0 resource.
type Resource string

const (
	ResourceBandwidth Resource = "bandwidth"
	ResourceEnergy    Resource = "energy"
)

// TRC20TransferParams carries the signed facts of trc20_transfer.
type TRC20TransferParams struct {
	Reference

	Token    string
	To       string
	Amount   string
	FeeLimit int64
}

func (TRC20TransferParams) Family() protocol.Family   { return protocol.FamilyTron }
func (TRC20TransferParams) Kind() protocol.IntentKind { return ActionTRC20Transfer.Kind() }
func (TRC20TransferParams) Form() chain.Form          { return chain.FormTransaction }

// ContractCallParams carries an opaque TriggerSmartContract call. Owner and
// permission come only from the local signing context.
type ContractCallParams struct {
	Reference

	To       string
	Value    int64
	Data     []byte
	FeeLimit int64
}

func (ContractCallParams) Family() protocol.Family   { return protocol.FamilyTron }
func (ContractCallParams) Kind() protocol.IntentKind { return ActionContractCall.Kind() }
func (ContractCallParams) Form() chain.Form          { return chain.FormTransaction }

// AccountCreateParams carries the signed facts of account_create.
type AccountCreateParams struct {
	Reference

	To string
}

func (AccountCreateParams) Family() protocol.Family   { return protocol.FamilyTron }
func (AccountCreateParams) Kind() protocol.IntentKind { return ActionAccountCreate.Kind() }
func (AccountCreateParams) Form() chain.Form          { return chain.FormTransaction }

// StakeParams carries the signed facts of stake.
type StakeParams struct {
	Reference

	Resource Resource
	Amount   int64
}

func (StakeParams) Family() protocol.Family   { return protocol.FamilyTron }
func (StakeParams) Kind() protocol.IntentKind { return ActionStake.Kind() }
func (StakeParams) Form() chain.Form          { return chain.FormTransaction }

// DelegateResourceParams carries the signed facts of delegate_resource.
type DelegateResourceParams struct {
	Reference

	To       string
	Resource Resource
	Amount   int64
}

func (DelegateResourceParams) Family() protocol.Family   { return protocol.FamilyTron }
func (DelegateResourceParams) Kind() protocol.IntentKind { return ActionDelegateResource.Kind() }
func (DelegateResourceParams) Form() chain.Form          { return chain.FormTransaction }

// UndelegateResourceParams carries the signed facts of undelegate_resource.
type UndelegateResourceParams struct {
	Reference

	To       string
	Resource Resource
	Amount   int64
}

func (UndelegateResourceParams) Family() protocol.Family   { return protocol.FamilyTron }
func (UndelegateResourceParams) Kind() protocol.IntentKind { return ActionUndelegateResource.Kind() }
func (UndelegateResourceParams) Form() chain.Form          { return chain.FormTransaction }

// UnstakeParams carries the signed facts of unstake.
type UnstakeParams struct {
	Reference

	Resource Resource
	Amount   int64
}

func (UnstakeParams) Family() protocol.Family   { return protocol.FamilyTron }
func (UnstakeParams) Kind() protocol.IntentKind { return ActionUnstake.Kind() }
func (UnstakeParams) Form() chain.Form          { return chain.FormTransaction }

// WithdrawUnstakedParams carries the signed facts of withdraw_unstaked.
type WithdrawUnstakedParams struct {
	Reference
}

func (WithdrawUnstakedParams) Family() protocol.Family   { return protocol.FamilyTron }
func (WithdrawUnstakedParams) Kind() protocol.IntentKind { return ActionWithdrawUnstaked.Kind() }
func (WithdrawUnstakedParams) Form() chain.Form          { return chain.FormTransaction }

func (r Reference) deadline() int64 { return r.ExpirationUnixMs }
