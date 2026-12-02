package tron

import "github.com/vilna-io/vks-core/protocol"

// Action is the closed catalogue of semantic Tron actions admitted by NewIntent.
// Structural codecs do not determine whether an account can sign an intent.
/*
ENUM(
Transfer=transfer
TRC20Transfer=trc20_transfer
AccountCreate=account_create
Stake=stake
DelegateResource=delegate_resource
UndelegateResource=undelegate_resource
Unstake=unstake
WithdrawUnstaked=withdraw_unstaked
ContractCall=contract_call
).
*/
type Action string

// Kind reports the protocol.IntentKind this action names: the value
// carried on chain.Intent, chain.View and every fixture that compares
// against it. A family can add an Action member without protocol ever
// changing.
func (a Action) Kind() protocol.IntentKind { return protocol.IntentKind(a) }
