package transactioncontext_service

import (
	"fmt"
	"strings"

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
		return nil, fmt.Errorf("unsupported decoded Bitcoin parameters: %w", errorz.BackendFailure)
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
		return nil, fmt.Errorf("invalid stored context intent: %w", errorz.StorageFailure)
	}
	if intent.Kind != stored.Kind || intent.ChainGID != stored.ChainGID {
		return nil, fmt.Errorf("invalid stored context intent: %w", errorz.StorageFailure)
	}
	if intent.Hash() != stored.IntentHash {
		return nil, fmt.Errorf("invalid stored context intent: %w", errorz.StorageFailure)
	}
	params, decodeErr := bitcoin.DecodeParams(intent.ChainIntent())
	if decodeErr != nil {
		return nil, fmt.Errorf("invalid stored Bitcoin parameters: %w", errorz.StorageFailure)
	}

	return params, nil
}
