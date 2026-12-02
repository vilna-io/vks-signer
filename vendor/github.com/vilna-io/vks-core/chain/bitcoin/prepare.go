package bitcoin

import (
	"fmt"
	"math"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/vilna-io/vks-core/chain"
)

// transactionVersion is the version this package assembles.
const transactionVersion = 2

// rbfSequence opts every input into BIP-125 replace-by-fee while leaving
// locktime enabled. A transaction stuck below the relay fee can therefore be
// replaced without changing the transaction shape the manager approved.
const rbfSequence = 0xfffffffd

// Prepare rebuilds and validates the intent, constructs the unsigned version
// 2 transaction, and computes one BIP-143 SIGHASH_ALL digest per input. The
// input amount comes from the intent's prevout description and is committed by
// BIP-143; a node given the real prevout rejects a signature made after an
// untrusted hub understated that amount.
func Prepare(acc chain.Account, intent chain.Intent) (chain.SigningPlan, error) {
	_, plan, err := prepareIntent(acc, intent)
	if err != nil {
		return chain.SigningPlan{}, err
	}

	return plan, nil
}

// prepareIntent is the ramp Prepare and View share: one rebuild of the
// intent, and the plan its BIP-143 digests form. View needs both -- the built
// transaction for the inputs, outputs and fee it renders, the plan for the
// digests a manager approves -- and asking Prepare
// for the plan and then rebuilding again would decode, re-validate and
// re-derive the same transaction a second time.
//
// Assemble deliberately does NOT come through here: it reconstructs the
// same pair from the intent it is handed and then compares the result
// against the plan it was given, which is a check only because the two
// computations are independent.
func prepareIntent(acc chain.Account, intent chain.Intent) (built, chain.SigningPlan, error) {
	b, err := rebuildIntent(acc, intent)
	if err != nil {
		return built{}, chain.SigningPlan{}, err
	}

	tx, fetcher, err := buildUnsigned(b)
	if err != nil {
		return built{}, chain.SigningPlan{}, err
	}

	requests, err := signingRequests(b, tx, fetcher)
	if err != nil {
		return built{}, chain.SigningPlan{}, err
	}

	return b, chain.SigningPlan{Account: acc, Requests: requests}, nil
}

// signingRequests derives the one request per input shared by Prepare and
// Assemble's independent plan reconstruction.
func signingRequests(b built, tx *wire.MsgTx,
	fetcher *txscript.MultiPrevOutFetcher) ([]chain.SigningRequest, error) {
	sigHashes := txscript.NewTxSigHashes(tx, fetcher)
	scriptCode, err := p2wpkhScriptCode(b.own.keyHash)
	if err != nil {
		return nil, err
	}

	requests := make([]chain.SigningRequest, len(tx.TxIn))
	for idx := range tx.TxIn {
		digest, digestErr := sighashForInput(
			tx,
			idx,
			scriptCode,
			int64(b.intent.Inputs[idx].Amount),
			sigHashes,
		)
		if digestErr != nil {
			return nil, fmt.Errorf(
				"%w: computing the BIP-143 digest for input %d: %w",
				chain.ErrIntentInvalid,
				idx,
				digestErr,
			)
		}

		requests[idx] = chain.SigningRequest{
			Index:   idx,
			Message: digest,
			Label:   fmt.Sprintf("input %d", idx),
		}
	}

	return requests, nil
}

// buildUnsigned constructs the transaction and the complete prevout view
// txscript needs for BIP-143 caching and final script verification.
func buildUnsigned(b built) (*wire.MsgTx, *txscript.MultiPrevOutFetcher, error) {
	tx := wire.NewMsgTx(b.version)
	tx.LockTime = b.lockTime
	fetcher := txscript.NewMultiPrevOutFetcher(nil)

	for idx, input := range b.intent.Inputs {
		hash, err := chainhash.NewHashFromStr(input.TxID)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: input %d txid: %w", chain.ErrIntentInvalid, idx, err)
		}

		amount, err := wireAmount(fmt.Sprintf("input %d amount", idx), input.Amount)
		if err != nil {
			return nil, nil, err
		}

		outpoint := wire.OutPoint{Hash: *hash, Index: input.Vout}
		tx.AddTxIn(&wire.TxIn{
			PreviousOutPoint: outpoint,
			SignatureScript:  nil,
			Witness:          nil,
			Sequence:         input.Sequence,
		})
		fetcher.AddPrevOut(outpoint, &wire.TxOut{
			Value:    amount,
			PkScript: input.ScriptPubKey,
		})
	}

	for idx, output := range b.outputs {
		amount, err := wireAmount(fmt.Sprintf("output %d amount", idx), output.Amount)
		if err != nil {
			return nil, nil, err
		}
		tx.AddTxOut(wire.NewTxOut(amount, output.ScriptPubKey))
	}

	return tx, fetcher, nil
}

// wireAmount checks the signed range of wire.TxOut.Value and txscript's
// inputAmount before conversion. Without it, a uint64 above MaxInt64 becomes
// a negative Bitcoin amount while still producing a signing digest.
func wireAmount(field string, amount uint64) (int64, error) {
	if amount > math.MaxInt64 {
		return 0, fmt.Errorf("%w: %s %d exceeds the Bitcoin wire amount range",
			chain.ErrIntentInvalid, field, amount)
	}

	return int64(amount), nil
}

// p2wpkhScriptCode is BIP-143's P2PKH scriptCode for both native and nested
// P2WPKH spends. The public-key hash is derived from the account, never taken
// from the intent.
func p2wpkhScriptCode(keyHash []byte) ([]byte, error) {
	script, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_DUP).
		AddOp(txscript.OP_HASH160).
		AddData(keyHash).
		AddOp(txscript.OP_EQUALVERIFY).
		AddOp(txscript.OP_CHECKSIG).
		Script()
	if err != nil {
		return nil, fmt.Errorf("%w: building the BIP-143 scriptCode: %w", chain.ErrIntentInvalid, err)
	}

	return script, nil
}

// sighashForInput keeps the btcd boundary narrow enough to pin against the
// published BIP-143 vector without duplicating the digest algorithm.
func sighashForInput(tx *wire.MsgTx, idx int, scriptCode []byte, amount int64,
	sigHashes *txscript.TxSigHashes) ([]byte, error) {
	digest, err := txscript.CalcWitnessSigHash(
		scriptCode,
		sigHashes,
		txscript.SigHashAll,
		tx,
		idx,
		amount,
	)
	if err != nil {
		return nil, fmt.Errorf("calculating the BIP-143 SIGHASH_ALL digest for input %d: %w", idx, err)
	}

	return digest, nil
}
