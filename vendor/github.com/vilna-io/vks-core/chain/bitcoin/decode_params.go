package bitcoin

import (
	"fmt"
	"slices"

	"github.com/vilna-io/vks-core/chain"
)

// DecodeParams recovers owned typed parameters from an intent without an account
// or signing eligibility checks. It does not determine whether an intent is signable.
func DecodeParams(i chain.Intent) (chain.Params, error) {
	err := admitChainGID(i.ChainGID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains((Family{}).Actions(), i.Kind) {
		return nil, fmt.Errorf("%w: %q", chain.ErrKindUnsupported, i.Kind)
	}
	if i.Kind == ActionTransaction.Kind() {
		return decodeOwnedTransactionParams(i.Payload)
	}
	t, err := DecodeIntent(i.Payload)
	if err != nil {
		return nil, err
	}
	for n := range t.Inputs {
		t.Inputs[n].ScriptPubKey = slices.Clone(t.Inputs[n].ScriptPubKey)
	}
	p := TransferParams{To: t.To, Amount: t.Amount, Inputs: t.Inputs, Change: t.Change}
	err = checkParamsShape(p)
	if err != nil {
		return nil, err
	}

	return p, nil
}

func decodeOwnedTransactionParams(payload []byte) (TransactionParams, error) {
	params, err := DecodeTransaction(payload)
	if err != nil {
		return TransactionParams{}, err
	}
	for index := range params.Inputs {
		params.Inputs[index].ScriptPubKey = slices.Clone(params.Inputs[index].ScriptPubKey)
	}
	for index := range params.Outputs {
		params.Outputs[index].ScriptPubKey = slices.Clone(params.Outputs[index].ScriptPubKey)
	}

	return params, nil
}
