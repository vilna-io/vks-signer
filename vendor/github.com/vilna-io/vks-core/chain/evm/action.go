package evm

import "github.com/vilna-io/vks-core/protocol"

// Action is the family's closed catalogue. Transparent actions and opaque
// contract calls share self/sponsored payments; delegation produces a signed
// revocation, and sponsor envelopes fund gas without decoding carried calls.
// Each declared action has an owned params type and canonical codec.
/*
ENUM(
Transfer=transfer,
ERC20Transfer=erc20_transfer,
ERC20Approve=erc20_approve,
Delegation=delegation,
SponsorEnvelope=sponsor_envelope,
SponsorDelegation=sponsor_delegation,
ContractCall=contract_call
).
*/
type Action string

// Kind reports the protocol.IntentKind this action names: the value
// carried on chain.Intent, chain.View and every fixture that compares
// against it. A family can add an Action member without protocol ever
// changing.
func (a Action) Kind() protocol.IntentKind { return protocol.IntentKind(a) }
