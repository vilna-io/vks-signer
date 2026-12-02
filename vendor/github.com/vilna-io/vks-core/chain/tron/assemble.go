package tron

import (
	"encoding/hex"
	"fmt"

	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/secp256k1"
)

// digestBytes is the width of the signing digest a Tron SigningRequest
// carries: sha256 over raw_data.
const digestBytes = 32

// Assemble verifies exact signature coverage, rebuilds raw_data from the
// intent, checks that its digest is the one the plan names, and independently
// recovers the account key from the final r||s||v form before returning the
// broadcastable Transaction protobuf.
func (Family) Assemble(i chain.Intent, plan chain.SigningPlan, sigs []chain.Signature) (chain.Assembled, error) {
	planDigest, err := verifyPlanShape(plan, sigs)
	if err != nil {
		return chain.Assembled{}, err
	}

	rebuilt, err := rebuildTransaction(plan.Account, i)
	if err != nil {
		return chain.Assembled{}, err
	}

	if rebuilt.digest != planDigest {
		return chain.Assembled{}, fmt.Errorf(
			"%w: the intent's raw_data digest does not equal the plan's request",
			chain.ErrPlanMismatch,
		)
	}

	// RecoverableSignature converts DER to Tron's r||s||v wire form -- two
	// 32-byte components with the parity byte last -- and is the union of
	// the checks this package used to make inline before accepting a
	// signature: low S, full verification against this key and this digest,
	// the DER parse, RecoverParity as the only source of v, and a final
	// independent recovery from the assembled bytes themselves.
	signature, err := secp256k1.RecoverableSignature(plan.Account.PublicKey, planDigest, sigs[0].Value)
	if err != nil {
		return chain.Assembled{}, fmt.Errorf("%w: building the recoverable signature form: %w",
			chain.ErrAssemblyFailed, err)
	}

	tx := &core.Transaction{
		RawData:   rebuilt.raw,
		Signature: [][]byte{signature[:]},
		Ret:       nil,
		PqAuthSig: nil,
	}

	encoded, err := deterministicMarshal().Marshal(tx)
	if err != nil {
		return chain.Assembled{}, fmt.Errorf("%w: encoding signed transaction: %w", chain.ErrAssemblyFailed, err)
	}

	return chain.Assembled{
		Form: chain.FormTransaction,
		Raw:  encoded,
		TxID: hex.EncodeToString(planDigest[:]),
	}, nil
}

// verifyPlanShape enforces the one-request Tron plan before indexing either
// slice. CheckCoverage then rejects missing, duplicated and unknown answers.
func verifyPlanShape(plan chain.SigningPlan, sigs []chain.Signature) ([32]byte, error) {
	if len(plan.Requests) != 1 {
		return [32]byte{}, fmt.Errorf("%w: Tron signs exactly one request, got %d",
			chain.ErrSignatureCountMismatch, len(plan.Requests))
	}

	request := plan.Requests[0]
	if request.Index != 0 {
		return [32]byte{}, fmt.Errorf("%w: signing request index is %d, want 0",
			chain.ErrPlanMismatch, request.Index)
	}

	if len(request.Message) != digestBytes {
		return [32]byte{}, fmt.Errorf("%w: signing request message has length %d, want %d",
			chain.ErrPlanMismatch, len(request.Message), digestBytes)
	}

	// The label binds the human audit trail to the request the way
	// bitcoin's checkPlanMatches does; a plan whose one request is labelled
	// anything else was not built by this package's Prepare. The received
	// label is not echoed back: a plan reaching Assemble may come from an
	// untrusted hub, and no message here carries its strings.
	if request.Label != signingLabel {
		return [32]byte{}, fmt.Errorf("%w: signing request is not labelled %q",
			chain.ErrPlanMismatch, signingLabel)
	}

	err := chain.CheckCoverage(plan, sigs)
	if err != nil {
		return [32]byte{}, fmt.Errorf("checking signature coverage: %w", err)
	}

	var digest [digestBytes]byte
	copy(digest[:], request.Message)

	return digest, nil
}
