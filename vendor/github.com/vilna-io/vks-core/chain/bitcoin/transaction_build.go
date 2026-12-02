package bitcoin

import (
	"fmt"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/vilna-io/vks-core/chain"
)

func completeTransaction(p TransactionParams, acc chain.Account, gid string) (built, error) {
	err := checkTransactionShape(p)
	if err != nil {
		return built{}, err
	}
	kind, err := servedInputKind(acc)
	if err != nil {
		return built{}, err
	}
	own, err := newOwnScripts(acc.PublicKey)
	if err != nil {
		return built{}, err
	}
	intent := TxIntent{Inputs: p.Inputs, To: "", Amount: 0, Change: 0}
	err = validateInputs(intent, own.scriptOf(kind))
	if err != nil {
		return built{}, err
	}
	params, name, err := paramsFor(gid)
	if err != nil {
		return built{}, err
	}
	fee, err := transactionFee(p)
	if err != nil {
		return built{}, err
	}
	size := transactionVSize(p, kind)
	if size > maxStandardVSize {
		return built{}, fmt.Errorf("%w: transaction exceeds %d vB", chain.ErrIntentInvalid, maxStandardVSize)
	}
	err = validateFeeRate(fee, size)
	if err != nil {
		return built{}, err
	}

	return built{
		intent:      intent,
		own:         own,
		kind:        kind,
		params:      params,
		networkName: name,
		version:     p.Version,
		lockTime:    p.LockTime,
		outputs:     p.Outputs,
		fee:         fee,
		vsize:       size,
	}, nil
}

func transactionFee(p TransactionParams) (uint64, error) {
	sumInputs, err := transactionInputTotal(p.Inputs)
	if err != nil {
		return 0, err
	}
	sumOutputs, err := transactionOutputTotal(p.Outputs)
	if err != nil {
		return 0, err
	}
	if sumInputs <= sumOutputs {
		return 0, fmt.Errorf("%w: inputs must exceed outputs", ErrFeeInvalid)
	}

	return sumInputs - sumOutputs, nil
}

func transactionInputTotal(inputs []Input) (uint64, error) {
	var total uint64
	for index, input := range inputs {
		_, err := wireAmount("input amount", input.Amount)
		if err != nil {
			return 0, err
		}
		next, ok := checkedAdd(total, input.Amount)
		if !ok {
			return 0, fmt.Errorf("%w: input sum overflow at %d", ErrFeeInvalid, index)
		}
		total = next
	}

	return total, nil
}

func transactionOutputTotal(outputs []Output) (uint64, error) {
	var total uint64
	for index, output := range outputs {
		_, err := wireAmount("output amount", output.Amount)
		if err != nil {
			return 0, err
		}
		next, ok := checkedAdd(total, output.Amount)
		if !ok {
			return 0, fmt.Errorf("%w: output sum overflow at %d", ErrFeeInvalid, index)
		}
		total = next
		// Unspendable outputs, including OP_RETURN, have no spending cost.
		if !txscript.IsUnspendable(output.ScriptPubKey) && output.Amount < DustThreshold(output.ScriptPubKey) {
			return 0, fmt.Errorf("%w: output %d", ErrDustOutput, index)
		}
	}

	return total, nil
}

const (
	transactionFixedBytes   = 8 // version and locktime
	witnessMarkerFlagWeight = 2
)

func transactionVSize(p TransactionParams, kind inputKind) int {
	baseBytes := transactionFixedBytes + wire.VarIntSerializeSize(uint64(len(p.Inputs))) +
		wire.VarIntSerializeSize(uint64(len(p.Outputs)))
	weight := baseBytes*weightUnitsPerVByte + witnessMarkerFlagWeight
	inputWeight := p2wpkhInputWeight
	if kind == kindP2SHP2WPKH {
		inputWeight = p2shP2wpkhInputWeight
	}
	weight += len(p.Inputs) * inputWeight
	for _, output := range p.Outputs {
		outputBytes := txOutAmountLen + wire.VarIntSerializeSize(
			uint64(len(output.ScriptPubKey)),
		) + len(
			output.ScriptPubKey,
		)
		weight += outputBytes * weightUnitsPerVByte
	}

	return (weight + weightUnitsPerVByte - 1) / weightUnitsPerVByte
}
