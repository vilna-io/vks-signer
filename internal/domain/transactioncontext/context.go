package transactioncontext

import (
	"time"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

type Reason string

const (
	NotConfigured   Reason = "not_configured"
	Timeout         Reason = "timeout"
	Unreachable     Reason = "unreachable"
	WrongNetwork    Reason = "wrong_network"
	InvalidResponse Reason = "invalid_response"
	RPCError        Reason = "rpc_error"
)

type Outpoint struct {
	TxID string
	Vout uint32
}
type Result struct {
	Status        string
	Reason        Reason
	Amount        string
	ScriptPubKey  string
	BestBlockHash string
}
type Item struct {
	InputIndex int
	SourceID   null.Null[ids.RPCSourceID]
	ObservedAt time.Time
	Result     Result
}

func Unavailable(reason Reason) Result {
	return Result{Status: "unavailable", Reason: reason, Amount: "", ScriptPubKey: "", BestBlockHash: ""}
}
