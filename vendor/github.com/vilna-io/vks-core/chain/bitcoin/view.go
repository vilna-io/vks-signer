package bitcoin

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

type bitcoinTransactionViewInput struct {
	TxID         string `json:"txid"`
	Vout         uint32 `json:"vout"`
	Amount       string `json:"amount"`
	ScriptPubKey string `json:"script_pubkey"`
	Sequence     uint32 `json:"sequence"`
}
type bitcoinTransactionViewOutput struct {
	Amount       string  `json:"amount"`
	ScriptPubKey string  `json:"script_pubkey"`
	Address      *string `json:"address"`
}
type bitcoinTransactionActionView struct {
	Kind     protocol.IntentKind            `json:"kind"`
	Version  int32                          `json:"version"`
	LockTime uint32                         `json:"lock_time"`
	Inputs   []bitcoinTransactionViewInput  `json:"inputs"`
	Outputs  []bitcoinTransactionViewOutput `json:"outputs"`
	Fee      string                         `json:"fee"`
	Vsize    int                            `json:"vsize"`
}
type bitcoinTransactionView struct {
	Family  string                       `json:"family"`
	Network string                       `json:"network"`
	Action  bitcoinTransactionActionView `json:"action"`
}

// View contains technical wire facts; input amounts remain unverified claims.
func View(acc chain.Account, i chain.Intent) (chain.View, error) {
	b, plan, err := prepareIntent(acc, i)
	if err != nil {
		return chain.View{}, err
	}
	inputs := make([]bitcoinTransactionViewInput, len(b.intent.Inputs))
	for j, input := range b.intent.Inputs {
		inputs[j] = bitcoinTransactionViewInput{
			TxID:         strings.ToLower(input.TxID),
			Vout:         input.Vout,
			Amount:       strconv.FormatUint(input.Amount, 10),
			ScriptPubKey: hex.EncodeToString(input.ScriptPubKey),
			Sequence:     input.Sequence,
		}
	}
	outputs := make([]bitcoinTransactionViewOutput, len(b.outputs))
	for j, out := range b.outputs {
		outputs[j] = bitcoinTransactionViewOutput{
			Amount:       strconv.FormatUint(out.Amount, 10),
			ScriptPubKey: hex.EncodeToString(out.ScriptPubKey),
			Address:      nil,
		}
		scriptClass, addresses, _, extractErr := txscript.ExtractPkScriptAddrs(out.ScriptPubKey, b.params)
		if extractErr == nil && len(addresses) == 1 &&
			scriptClass != txscript.PubKeyTy && scriptClass != txscript.MultiSigTy {
			address := addresses[0].EncodeAddress()
			outputs[j].Address = &address
		}
	}
	body, err := json.Marshal(
		bitcoinTransactionView{
			Family:  string(protocol.FamilyBitcoin),
			Network: b.networkName,
			Action: bitcoinTransactionActionView{
				Kind:     i.Kind,
				Version:  b.version,
				LockTime: b.lockTime,
				Inputs:   inputs,
				Outputs:  outputs,
				Fee:      strconv.FormatUint(b.fee, 10),
				Vsize:    b.vsize,
			},
		},
	)
	if err != nil {
		return chain.View{}, fmt.Errorf("encoding bitcoin view: %w", err)
	}
	digests := make([][]byte, len(plan.Requests))
	for j, r := range plan.Requests {
		digests[j] = r.Message
	}

	return chain.View{Kind: i.Kind, Form: chain.FormTransaction, Digests: digests, Body: body}, nil
}
