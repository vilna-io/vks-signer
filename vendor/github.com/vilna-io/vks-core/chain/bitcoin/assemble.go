package bitcoin

import (
	"bytes"
	"fmt"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/secp256k1"
)

// signatureDigestSize is the size of the BIP-143 digest handed to ECDSA.
const signatureDigestSize = 32

// Assemble requires signatures to cover the plan exactly once, reconstructs
// the transaction and its BIP-143 requests from the intent, verifies every
// DER signature, and finally runs Bitcoin's script engine for every input.
// Nothing broadcastable is returned unless all of those independent checks
// agree.
func Assemble(intent chain.Intent, plan chain.SigningPlan,
	sigs []chain.Signature) (chain.Assembled, error) {
	err := chain.CheckCoverage(plan, sigs)
	if err != nil {
		return chain.Assembled{}, fmt.Errorf("checking signature coverage: %w", err)
	}

	b, err := rebuildIntent(plan.Account, intent)
	if err != nil {
		return chain.Assembled{}, err
	}

	tx, fetcher, err := buildUnsigned(b)
	if err != nil {
		return chain.Assembled{}, err
	}

	requests, err := signingRequests(b, tx, fetcher)
	if err != nil {
		return chain.Assembled{}, err
	}

	err = checkPlanMatches(plan, requests)
	if err != nil {
		return chain.Assembled{}, err
	}

	signatures := signaturesByIndex(sigs)
	err = verifyAndAttach(tx, b, plan.Account.PublicKey, requests, signatures)
	if err != nil {
		return chain.Assembled{}, err
	}

	err = verifyEveryInput(tx, b, fetcher)
	if err != nil {
		return chain.Assembled{}, err
	}
	weight := tx.SerializeSizeStripped()*(weightUnitsPerVByte-1) + tx.SerializeSize()
	actualVSize := (weight + weightUnitsPerVByte - 1) / weightUnitsPerVByte
	if actualVSize > maxStandardVSize {
		return chain.Assembled{}, fmt.Errorf("%w: signed transaction exceeds size policy", chain.ErrAssemblyFailed)
	}

	var raw bytes.Buffer
	err = tx.Serialize(&raw)
	if err != nil {
		return chain.Assembled{}, fmt.Errorf("%w: serializing the transaction: %w", chain.ErrAssemblyFailed, err)
	}

	return chain.Assembled{Form: chain.FormTransaction, Raw: raw.Bytes(), TxID: tx.TxHash().String()}, nil
}

// checkPlanMatches rejects a plan unless every request exactly matches the
// independently reconstructed request at the same position. Labels and
// indices are included: they bind the human audit trail and signature routing
// to the transaction, not just the digest bytes.
func checkPlanMatches(plan chain.SigningPlan, requests []chain.SigningRequest) error {
	if len(plan.Requests) != len(requests) {
		return fmt.Errorf("%w: plan has %d requests, rebuilt intent has %d",
			chain.ErrPlanMismatch, len(plan.Requests), len(requests))
	}

	for idx, request := range requests {
		planned := plan.Requests[idx]
		if planned.Index != request.Index ||
			planned.Label != request.Label ||
			!bytes.Equal(planned.Message, request.Message) {
			return fmt.Errorf("%w: request %d differs from the rebuilt intent", chain.ErrPlanMismatch, idx)
		}
	}

	return nil
}

func signaturesByIndex(sigs []chain.Signature) map[int][]byte {
	indexed := make(map[int][]byte, len(sigs))
	for _, sig := range sigs {
		indexed[sig.Index] = sig.Value
	}

	return indexed
}

// verifyAndAttach validates the low-S DER signature for the digest belonging
// to each input before putting it into the witness. Index routing is explicit:
// slice order cannot silently attach a valid signature to the wrong input.
func verifyAndAttach(tx *wire.MsgTx, b built, publicKey []byte, requests []chain.SigningRequest,
	signatures map[int][]byte) error {
	var signatureScript []byte

	if b.kind == kindP2SHP2WPKH {
		var err error

		signatureScript, err = txscript.NewScriptBuilder().AddData(b.own.redeem).Script()
		if err != nil {
			return fmt.Errorf("%w: building the P2SH-P2WPKH signature script: %w", chain.ErrAssemblyFailed, err)
		}
	}

	for _, request := range requests {
		if len(request.Message) != signatureDigestSize {
			return fmt.Errorf("%w: input %d digest has length %d, want %d",
				chain.ErrAssemblyFailed, request.Index, len(request.Message), signatureDigestSize)
		}

		der := signatures[request.Index]
		digest := [signatureDigestSize]byte(request.Message)
		err := secp256k1.Verify(publicKey, digest, der)
		if err != nil {
			return fmt.Errorf("%w: signature for input %d does not verify: %w",
				chain.ErrAssemblyFailed, request.Index, err)
		}

		signatureWithHashType := make([]byte, len(der)+1)
		copy(signatureWithHashType, der)
		signatureWithHashType[len(der)] = byte(txscript.SigHashAll)

		tx.TxIn[request.Index].Witness = wire.TxWitness{
			signatureWithHashType,
			b.own.compressed,
		}
		tx.TxIn[request.Index].SignatureScript = signatureScript
	}

	return nil
}

// verifyEveryInput runs the consensus-aware script interpreter over the
// finished transaction. The error names only the input index; signatures,
// scripts and transaction bytes never enter an error message.
func verifyEveryInput(tx *wire.MsgTx, b built,
	fetcher *txscript.MultiPrevOutFetcher) error {
	sigHashes := txscript.NewTxSigHashes(tx, fetcher)

	for idx, input := range b.intent.Inputs {
		engine, err := txscript.NewEngine(
			input.ScriptPubKey,
			tx,
			idx,
			txscript.StandardVerifyFlags,
			nil,
			sigHashes,
			int64(input.Amount),
			fetcher,
		)
		if err != nil {
			return fmt.Errorf("%w: creating the script engine for input %d: %w",
				chain.ErrAssemblyFailed, idx, err)
		}

		err = engine.Execute()
		if err != nil {
			return fmt.Errorf("%w: script verification failed for input %d: %w",
				chain.ErrAssemblyFailed, idx, err)
		}
	}

	return nil
}
