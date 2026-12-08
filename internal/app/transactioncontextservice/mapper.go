package transactioncontextservice

import (
	"strings"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"

	tx "github.com/vilna-io/vks-signer/internal/domain/transaction"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// acceptedOutpoints decodes immutable family parameters without re-preparation.
func acceptedOutpoints(stored *tx.Transaction) ([]tc.Outpoint, error) {
	if !strings.HasPrefix(stored.ChainGID, "bip122:") {
		return []tc.Outpoint{}, nil
	}
	switch stored.Kind {
	case bitcoin.ActionTransfer.Kind(), bitcoin.ActionTransaction.Kind():
	default:
		return []tc.Outpoint{}, nil
	}
	params, err := acceptedParams(stored)
	if err != nil {
		return nil, err
	}
	var accepted []bitcoin.Input
	switch value := params.(type) {
	case bitcoin.TransferParams:
		accepted = value.Inputs
	case bitcoin.TransactionParams:
		accepted = value.Inputs
	default:
		return nil, werr.Wrapf(errorz.BackendFailure, "unsupported decoded Bitcoin parameters")
	}
	inputs := make([]tc.Outpoint, len(accepted))
	for i, input := range accepted {
		inputs[i] = tc.Outpoint{TxID: input.TxID, Vout: input.Vout}
	}

	return inputs, nil
}

func acceptedParams(stored *tx.Transaction) (chain.Params, error) {
	intent, err := artifacts.DecodeTransactionIntent(stored.IntentBytes)
	if err != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "invalid stored context intent")
	}
	if intent.Kind != stored.Kind || intent.ChainGID != stored.ChainGID {
		return nil, werr.Wrapf(errorz.StorageFailure, "invalid stored context intent")
	}
	if intent.Hash() != stored.IntentHash {
		return nil, werr.Wrapf(errorz.StorageFailure, "invalid stored context intent")
	}
	params, decodeErr := bitcoin.DecodeParams(intent.ChainIntent())
	if decodeErr != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "invalid stored Bitcoin parameters")
	}

	return params, nil
}

// toTransactionContextView projects the observations into the sealed prevout
// variants. A status outside the three the lookup can produce is a fault of this
// service, never a partial answer: the whole read fails with BackendFailure.
func toTransactionContextView(intentHash string, items []tc.Item) (view.TransactionContextView, error) {
	out := view.TransactionContextView{
		IntentHash: intentHash,
		Items:      make([]view.TransactionContextItemView, len(items)),
	}
	for i, item := range items {
		result, err := toPrevoutResultView(item.Result)
		if err != nil {
			return view.TransactionContextView{}, err
		}
		var sourceID null.Null[uuid.UUID]
		if item.SourceID.Valid {
			sourceID = null.From(item.SourceID.Val.UUID())
		}
		out.Items[i] = view.TransactionContextItemView{
			InputIndex: item.InputIndex,
			SourceID:   sourceID,
			ObservedAt: item.ObservedAt,
			Result:     result,
		}
	}

	return out, nil
}

func toPrevoutResultView(result tc.Result) (view.PrevoutResultView, error) {
	switch result.Status {
	case "available":
		return view.PrevoutAvailableView{
			Amount:        result.Amount,
			ScriptPubKey:  result.ScriptPubKey,
			BestBlockHash: result.BestBlockHash,
		}, nil
	case "not_found":
		return view.PrevoutNotFoundView{}, nil
	case "unavailable":
		return view.PrevoutUnavailableView{Reason: string(result.Reason)}, nil
	default:
		return nil, werr.Wrapf(errorz.BackendFailure, "unknown prevout status %q", result.Status)
	}
}
