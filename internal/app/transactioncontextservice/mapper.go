package transactioncontextservice

import (
	"strings"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"

	tx "github.com/vilna-io/vks-signer/internal/domain/transaction"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
	"github.com/vilna-io/vks-signer/internal/errorz"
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
