package bitcoin

import "github.com/vilna-io/vks-core/protocol"

// Action is Bitcoin's closed set of supported intent kinds.
/*
ENUM(
Transfer=transfer
Transaction=transaction
).
*/
type Action string

// Kind reports the protocol.IntentKind this action names: the value
// carried on chain.Intent, chain.View and every fixture that compares
// against it. A family can add an Action member without protocol ever
// changing.
func (a Action) Kind() protocol.IntentKind { return protocol.IntentKind(a) }
