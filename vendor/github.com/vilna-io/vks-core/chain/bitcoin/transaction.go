package bitcoin

import (
	"fmt"
	"math"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Output is an ordered wire output, without an asserted address.
type Output struct {
	Amount       uint64
	ScriptPubKey []byte
}

// TransactionParams describes the complete transaction, without coin selection or change insertion.
type TransactionParams struct {
	Version  int32
	LockTime uint32
	Inputs   []Input
	Outputs  []Output
}

func (TransactionParams) Family() protocol.Family   { return protocol.FamilyBitcoin }
func (TransactionParams) Kind() protocol.IntentKind { return ActionTransaction.Kind() }
func (TransactionParams) Form() chain.Form          { return chain.FormTransaction }

func checkTransactionShape(p TransactionParams) error {
	if len(p.Inputs) == 0 || len(p.Outputs) == 0 {
		return fmt.Errorf("%w: inputs and outputs must be nonempty", chain.ErrIntentInvalid)
	}

	return checkParamsShape(TransferParams{To: "", Amount: 0, Inputs: p.Inputs, Change: 0})
}

// checkTransactionBudget rejects oversized raw data before encoding copies it.
// The complete canonical result is checked separately, including field overhead.
func checkTransactionBudget(p TransactionParams) error {
	if len(p.Inputs) > maxInputs || len(p.Outputs) > chain.MaxIntentPayloadBytes {
		return fmt.Errorf("%w: oversized transaction lists", chain.ErrIntentInvalid)
	}

	size := uint64(0)
	for _, input := range p.Inputs {
		size += uint64(len(input.TxID)) + uint64(len(input.ScriptPubKey))
		if size > chain.MaxIntentPayloadBytes {
			return fmt.Errorf("%w: oversized input data", chain.ErrIntentInvalid)
		}
	}
	for _, output := range p.Outputs {
		size += uint64(len(output.ScriptPubKey))
		if size > chain.MaxIntentPayloadBytes {
			return fmt.Errorf("%w: oversized scripts", chain.ErrIntentInvalid)
		}
	}

	return nil
}

// EncodeTransaction encodes all ordered transaction fields canonically.
func EncodeTransaction(p TransactionParams) ([]byte, error) {
	err := checkTransactionBudget(p)
	if err != nil {
		return nil, err
	}

	payload := canonical.New().
		Uint64(intentVersion).
		Uint64(uint64(uint32(p.Version))).
		Uint64(uint64(p.LockTime)).
		Repeated(len(p.Inputs), func(i int, sub *canonical.Encoder) {
			input := p.Inputs[i]
			sub.Nested(canonical.New().
				String(input.TxID).
				Uint64(uint64(input.Vout)).
				Uint64(input.Amount).
				Bytes(input.ScriptPubKey).
				Uint64(uint64(input.Sequence)).
				Finish())
		}).
		Repeated(len(p.Outputs), func(i int, sub *canonical.Encoder) {
			output := p.Outputs[i]
			sub.Nested(canonical.New().Uint64(output.Amount).Bytes(output.ScriptPubKey).Finish())
		}).
		Finish()
	err = chain.CheckIntentPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("checking transaction payload: %w", err)
	}

	return payload, nil
}

// DecodeTransaction performs structural decoding, independent of account ownership.
func DecodeTransaction(payload []byte) (TransactionParams, error) {
	err := chain.CheckIntentPayload(payload)
	if err != nil {
		return TransactionParams{}, fmt.Errorf("checking transaction payload: %w", err)
	}
	decoder, err := canonical.NewDecoder(payload)
	if err != nil {
		return TransactionParams{}, fmt.Errorf("%w: decoding transaction: %w", chain.ErrIntentInvalid, err)
	}
	params, err := decodeTransactionFields(decoder)
	if err != nil {
		return TransactionParams{}, err
	}
	err = decoder.Finish()
	if err != nil {
		return TransactionParams{}, fmt.Errorf("%w: finishing transaction: %w", chain.ErrIntentInvalid, err)
	}
	err = checkTransactionShape(params)
	if err != nil {
		return TransactionParams{}, err
	}

	return params, nil
}

func decodeTransactionFields(decoder *canonical.Decoder) (TransactionParams, error) {
	var params TransactionParams
	version, err := decoder.Uint64()
	if err != nil {
		return params, fmt.Errorf("%w: reading transaction version: %w", chain.ErrIntentInvalid, err)
	}
	if version != intentVersion {
		return params, fmt.Errorf("%w: unsupported transaction payload version %d", chain.ErrIntentInvalid, version)
	}
	wireVersion, err := decodeTransactionUint32(decoder, "version")
	if err != nil {
		return params, err
	}
	params.Version = int32(wireVersion)
	params.LockTime, err = decodeTransactionUint32(decoder, "locktime")
	if err != nil {
		return params, err
	}
	params.Inputs, err = decodeTransactionInputs(decoder)
	if err != nil {
		return params, err
	}
	params.Outputs, err = decodeTransactionOutputs(decoder)
	if err != nil {
		return params, err
	}

	return params, nil
}

// The same uint32 wire domain covers version bits, locktime, vout and sequence.
func decodeTransactionUint32(decoder *canonical.Decoder, field string) (uint32, error) {
	value, err := decoder.Uint64()
	if err != nil {
		return 0, fmt.Errorf("%w: reading %s: %w", chain.ErrIntentInvalid, field, err)
	}
	if value > math.MaxUint32 {
		return 0, fmt.Errorf("%w: %s exceeds uint32 wire representation", chain.ErrIntentInvalid, field)
	}

	return uint32(value), nil
}

func decodeTransactionInputs(decoder *canonical.Decoder) ([]Input, error) {
	elements, err := decoder.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading transaction inputs: %w", chain.ErrIntentInvalid, err)
	}
	if len(elements) > maxInputs {
		return nil, fmt.Errorf("%w: too many inputs", chain.ErrIntentInvalid)
	}
	inputs := make([]Input, len(elements))
	for index, element := range elements {
		inputs[index], err = decodeTransactionInput(element)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", index, err)
		}
	}

	return inputs, nil
}

func decodeTransactionInput(element []byte) (Input, error) {
	var input Input
	decoder, err := canonical.NewDecoder(element)
	if err != nil {
		return input, fmt.Errorf("%w: decoding input: %w", chain.ErrIntentInvalid, err)
	}
	input.TxID, err = decoder.String()
	if err != nil {
		return input, fmt.Errorf("%w: reading txid: %w", chain.ErrIntentInvalid, err)
	}
	input.Vout, err = decodeTransactionUint32(decoder, "vout")
	if err != nil {
		return input, err
	}
	input.Amount, err = decoder.Uint64()
	if err != nil {
		return input, fmt.Errorf("%w: reading input amount: %w", chain.ErrIntentInvalid, err)
	}
	input.ScriptPubKey, err = decoder.Bytes()
	if err != nil {
		return input, fmt.Errorf("%w: reading input script: %w", chain.ErrIntentInvalid, err)
	}
	input.Sequence, err = decodeTransactionUint32(decoder, "sequence")
	if err != nil {
		return input, err
	}
	err = decoder.Finish()
	if err != nil {
		return input, fmt.Errorf("%w: finishing input: %w", chain.ErrIntentInvalid, err)
	}

	return input, nil
}

func decodeTransactionOutputs(decoder *canonical.Decoder) ([]Output, error) {
	elements, err := decoder.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading transaction outputs: %w", chain.ErrIntentInvalid, err)
	}
	outputs := make([]Output, len(elements))
	for index, element := range elements {
		outputs[index], err = decodeTransactionOutput(element)
		if err != nil {
			return nil, fmt.Errorf("output %d: %w", index, err)
		}
	}

	return outputs, nil
}

func decodeTransactionOutput(element []byte) (Output, error) {
	var output Output
	decoder, err := canonical.NewDecoder(element)
	if err != nil {
		return output, fmt.Errorf("%w: decoding output: %w", chain.ErrIntentInvalid, err)
	}
	output.Amount, err = decoder.Uint64()
	if err != nil {
		return output, fmt.Errorf("%w: reading output amount: %w", chain.ErrIntentInvalid, err)
	}
	output.ScriptPubKey, err = decoder.Bytes()
	if err != nil {
		return output, fmt.Errorf("%w: reading output script: %w", chain.ErrIntentInvalid, err)
	}
	err = decoder.Finish()
	if err != nil {
		return output, fmt.Errorf("%w: finishing output: %w", chain.ErrIntentInvalid, err)
	}

	return output, nil
}
