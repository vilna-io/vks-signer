package view

import (
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
)

// TransactionContextView is the local chain evidence read for one stored
// intent: what a node answered for each input the intent spends, never an
// approval and never part of what is signed. Items is never nil, an intent
// with nothing to look up has an empty list.
type TransactionContextView struct {
	IntentHash string
	Items      []TransactionContextItemView
}

// TransactionContextItemView is the observation of one input. SourceID names
// the RPC source that answered and is absent when no source is configured.
type TransactionContextItemView struct {
	InputIndex int
	SourceID   null.Null[uuid.UUID]
	ObservedAt time.Time
	Result     PrevoutResultView
}

// PrevoutResultView is what one lookup of an input came to: the node knew the
// output, did not know it, or could not be asked. The marker is unexported, so
// the three variants below are the whole set and `gochecksumtype` fails any
// switch over it, in any package, that misses one. Only the available variant
// has amounts and scripts, so an unavailable or unknown output cannot carry
// them by construction.
//
//sumtype:decl
type PrevoutResultView interface {
	prevoutResult()
}

// PrevoutAvailableView is an unspent output the node reported: its amount as
// the node spelled it, its locking script in hex, and the best block the
// answer was read at.
type PrevoutAvailableView struct {
	Amount        string
	ScriptPubKey  string
	BestBlockHash string
}

// PrevoutNotFoundView means the node answered and does not know the output.
type PrevoutNotFoundView struct{}

// PrevoutUnavailableView means no answer was obtained; Reason is the stable
// code of why (not configured, timeout, unreachable, wrong network, invalid
// response, RPC error).
type PrevoutUnavailableView struct {
	Reason string
}

func (PrevoutAvailableView) prevoutResult()   {}
func (PrevoutNotFoundView) prevoutResult()    {}
func (PrevoutUnavailableView) prevoutResult() {}
