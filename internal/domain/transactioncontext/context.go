package transactioncontext

import (
	"time"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Reason is why a context lookup of one input is unavailable.
//
// ENUM(NotConfigured=not_configured, Timeout=timeout, Unreachable=unreachable, WrongNetwork=wrong_network, InvalidResponse=invalid_response, RPCError=rpc_error)
//
//go:generate go tool go-enum --values
type Reason string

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
