package evm

import (
	"encoding/hex"
	"fmt"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/secp256k1"
)

// signatureComponentBytes is the width, in bytes, of r and s in the 64-byte
// R||S form secp256k1.ParseDER returns -- and, the same 32, the width of
// every fixed-size signature component this package assembles or decodes
// (a self-paid signing digest, an ActionSignature's R/VS, an
// AuthorizationTuple's R/S).
const signatureComponentBytes = 32

// EIP-2098 stores recovery parity in bit 255 of vs, which is bit 7 of the
// first byte in its big-endian encoding.
const compactSigParityBit = 7

// Assemble verifies sigs answer plan.Requests exactly once each, rebuilds
// the payload i describes independently of plan, and refuses unless the
// two agree -- on the signing hash(es) before a signature is even
// inspected, and on the recovered sender or authority afterwards. Only then
// does it attach the signature(s) and return the family's own Form: a
// broadcast-ready transaction for a self-paid action, or an Ingredient for
// Action.Delegation and a sponsored payment.
func (Family) Assemble(i chain.Intent, plan chain.SigningPlan, sigs []chain.Signature) (chain.Assembled, error) {
	err := verifyNonEmptyPlan(plan)
	if err != nil {
		return chain.Assembled{}, err
	}

	// The plan's account passes the family's own admission before anything
	// is rebuilt: an account of another family never reaches the sender
	// comparison -- after the ceremony has already produced its signatures
	// -- and a chain id outside the eip155 namespace is refused with the
	// admission sentinel, both the same way Prepare refuses them.
	err = admitAccount(plan.Account, i.ChainGID)
	if err != nil {
		return chain.Assembled{}, err
	}

	t, err := rebuildTransaction(i)
	if err != nil {
		return chain.Assembled{}, err
	}

	switch {
	case t.Action == ActionDelegation:
		return assembleDelegation(plan, sigs, t)
	case t.Action == ActionSponsorEnvelope || t.Action == ActionSponsorDelegation:
		return assembleEnvelope(plan, sigs, t)
	case t.Payment.Sponsored != nil:
		return assembleSponsored(plan, sigs, t)
	default:
		return assembleSelfPaidTransaction(t, plan, sigs)
	}
}

// verifyNonEmptyPlan rejects empty plans before indexing signing requests.
// Coverage alone accepts an empty plan paired with an empty signature set.
func verifyNonEmptyPlan(plan chain.SigningPlan) error {
	if len(plan.Requests) == 0 {
		return fmt.Errorf("%w: this family signs at least one request, got 0", chain.ErrSignatureCountMismatch)
	}

	return nil
}

// assembleSelfPaidTransaction is Assemble's continuation for a self-paid
// transaction (transfer, erc20_transfer, erc20_approve under Payment.Self):
// it verifies the plan's own shape and coverage, rebuilds the transaction
// independently of plan and refuses unless the two agree -- on the signing
// hash before a signature is even inspected, and on the recovered sender
// afterwards. Only then does it attach the signature and return anything
// broadcastable.
//
// A valid signature over a different digest must not authorize this payload.
func assembleSelfPaidTransaction(t TxIntent, plan chain.SigningPlan, sigs []chain.Signature) (chain.Assembled, error) {
	planDigest, err := verifyPlanShape(plan, sigs, signingLabel, "a self-paid transaction")
	if err != nil {
		return chain.Assembled{}, err
	}

	unsigned, err := finishPaidTransaction(t)
	if err != nil {
		return chain.Assembled{}, err
	}

	return assembleSignedTransaction(unsigned, t.ChainID, plan.Account, planDigest, sigs[0].Value)
}

// assembleSignedTransaction is the tail assembleSelfPaidTransaction and
// assembleEnvelope share, and the reason they cannot drift apart: the
// transaction each of them rebuilt independently of plan must hash to the
// digest the plan named, before a signature is even inspected; only then is
// the signature attached (attachSignature, which ecrecovers the assembled
// transaction's own sender back to acc) and the broadcast-ready bytes
// returned. Both paths produce chain.FormTransaction -- an envelope is an
// ordinary transaction from the sponsor's own account, and neither path ever
// yields an ingredient.
func assembleSignedTransaction(unsigned types.TxData, chainID uint64, acc chain.Account,
	planDigest [32]byte, sigDER []byte) (chain.Assembled, error) {
	signer := transactionSigner(chainID)

	if signer.Hash(types.NewTx(unsigned)) != planDigest {
		return chain.Assembled{}, fmt.Errorf(
			"%w: the intent's own signing hash does not equal the plan's -- "+
				"Assemble was not given the intent Prepare built this plan for",
			chain.ErrPlanMismatch)
	}

	signedTx, err := attachSignature(unsigned, signer, acc, planDigest, sigDER)
	if err != nil {
		return chain.Assembled{}, err
	}

	raw, err := signedTx.MarshalBinary()
	if err != nil {
		return chain.Assembled{}, fmt.Errorf("%w: marshalling the signed transaction: %w", chain.ErrAssemblyFailed, err)
	}

	return chain.Assembled{Form: chain.FormTransaction, Raw: raw, TxID: signedTx.Hash().Hex()}, nil
}

// verifyPlanShape checks that plan and sigs carry the one request, the one
// label and the one signature every single-request path this family builds
// produces, then returns the digest that request names. noun names the path
// in the count refusal ("a self-paid transaction", "an envelope", "a
// delegation"); label is the one Prepare put on the request. chain.CheckCoverage
// alone is not enough for the count half of that: it only compares plan and
// sigs to each other, and verifyNonEmptyPlan (Assemble's own first check) is
// what closes the 0-and-0 degenerate case before this function ever runs.
func verifyPlanShape(plan chain.SigningPlan, sigs []chain.Signature, label, noun string) ([32]byte, error) {
	if len(plan.Requests) != 1 {
		return [32]byte{}, fmt.Errorf("%w: %s signs exactly one request, got %d",
			chain.ErrSignatureCountMismatch, noun, len(plan.Requests))
	}

	// The label binds the manager's audit trail to the request, the same
	// way chain/tron's verifyPlanShape does: a plan whose one request is
	// labelled anything else was not built by this package's Prepare. The
	// digest comparison further down stops the wrong bytes from being
	// signed; it says nothing about the label that routes the trail. The
	// received label is not echoed back -- a plan reaching Assemble may
	// come from an untrusted hub, and no message here carries its strings.
	if plan.Requests[0].Label != label {
		return [32]byte{}, fmt.Errorf("%w: signing request is not labelled %q", chain.ErrPlanMismatch, label)
	}

	err := chain.CheckCoverage(plan, sigs)
	if err != nil {
		return [32]byte{}, fmt.Errorf("checking signature coverage: %w", err)
	}

	return requestDigest(plan.Requests[0])
}

// assembleDelegation is Assemble's continuation for Action.Delegation: it
// verifies the plan's single "authorization" request against the
// revocation's own tuple SigHash, attaches the signature and returns the
// resulting Ingredient -- Authorization alone, Action nil, since a
// revocation produces no action signature at all.
func assembleDelegation(plan chain.SigningPlan, sigs []chain.Signature, t TxIntent) (chain.Assembled, error) {
	gotDigest, err := verifyPlanShape(plan, sigs, authorizationSigningLabel, "a delegation")
	if err != nil {
		return chain.Assembled{}, err
	}

	unsigned := buildAuthorizationTuple(t)
	wantDigest := unsigned.SigHash()

	if gotDigest != wantDigest {
		return chain.Assembled{}, fmt.Errorf(
			"%w: the intent's own authorization tuple digest does not equal the plan's -- "+
				"Assemble was not given the intent Prepare built this plan for",
			chain.ErrPlanMismatch)
	}

	tuple, err := attachAuthorizationSignature(unsigned, plan.Account, wantDigest,
		sigByIndex(sigs, plan.Requests[0].Index))
	if err != nil {
		return chain.Assembled{}, err
	}

	return chain.Assembled{
		Form: chain.FormIngredient,
		Raw:  EncodeIngredient(Ingredient{Action: nil, Authorization: &tuple}),
		TxID: "0x" + hex.EncodeToString(wantDigest[:]),
	}, nil
}

// assembleEnvelope validates the single "transaction" request and rebuilds the
// transaction through finishEnvelope, repeating all envelope checks. Its signing
// hash must match the plan before a signature is attached. The result is a
// broadcast-ready transaction, not another ingredient.
func assembleEnvelope(plan chain.SigningPlan, sigs []chain.Signature, t TxIntent) (chain.Assembled, error) {
	planDigest, err := verifyPlanShape(plan, sigs, signingLabel, "an envelope")
	if err != nil {
		return chain.Assembled{}, err
	}

	env, err := finishEnvelope(plan.Account, t)
	if err != nil {
		return chain.Assembled{}, err
	}

	return assembleSignedTransaction(env.tx, t.ChainID, plan.Account, planDigest, sigs[0].Value)
}

// assembleSponsored checks request order and recomputes the HandleOps digest
// and optional authorization SigHash through finishSponsoredAction. Both must
// match the plan before signatures are attached to the resulting Ingredient.
func assembleSponsored(plan chain.SigningPlan, sigs []chain.Signature, t TxIntent) (chain.Assembled, error) {
	hint := t.Payment.Sponsored.Authorization

	err := verifySponsoredPlanShape(plan, sigs, hint)
	if err != nil {
		return chain.Assembled{}, err
	}

	action, err := finishSponsoredAction(plan.Account, t)
	if err != nil {
		return chain.Assembled{}, err
	}

	actionRequest := plan.Requests[len(plan.Requests)-1]

	gotActionDigest, err := requestDigest(actionRequest)
	if err != nil {
		return chain.Assembled{}, err
	}

	if gotActionDigest != action.digest {
		return chain.Assembled{}, fmt.Errorf(
			"%w: the intent's own HandleOps digest does not equal the plan's -- "+
				"Assemble was not given the intent Prepare built this plan for",
			chain.ErrPlanMismatch)
	}

	// The compact (r, vs) form ActionSignature carries: secp256k1.RecoverableSignature's
	// own R||S||V, split with the recovery parity folded into vs's own top
	// bit (vs = s | parity<<255) -- s is already guaranteed low-S by
	// RecoverableSignature itself, so that bit is always free.
	sig, err := secp256k1.RecoverableSignature(
		plan.Account.PublicKey, action.digest, sigByIndex(sigs, actionRequest.Index))
	if err != nil {
		return chain.Assembled{}, fmt.Errorf("%w: building the recoverable signature form: %w",
			chain.ErrAssemblyFailed, err)
	}

	var actionR, actionVS [32]byte

	copy(actionR[:], sig[:signatureComponentBytes])
	copy(actionVS[:], sig[signatureComponentBytes:2*signatureComponentBytes])
	actionVS[0] |= sig[2*signatureComponentBytes] << compactSigParityBit

	ingredient := Ingredient{
		Action: &ActionSignature{
			UserOps:       action.userOps,
			DelegateNonce: t.Payment.Sponsored.DelegateNonce,
			R:             actionR,
			VS:            actionVS,
		},
		Authorization: nil,
	}

	if hint != nil {
		var tuple AuthorizationTuple

		tuple, err = assembleSponsoredAuthorization(plan, sigs, t)
		if err != nil {
			return chain.Assembled{}, err
		}

		ingredient.Authorization = &tuple
	}

	return chain.Assembled{
		Form: chain.FormIngredient,
		Raw:  EncodeIngredient(ingredient),
		TxID: "0x" + hex.EncodeToString(action.digest[:]),
	}, nil
}

// verifySponsoredPlanShape checks signature coverage and request order:
// the optional installation authorization precedes the action digest.
func verifySponsoredPlanShape(plan chain.SigningPlan, sigs []chain.Signature, hint *Authorization) error {
	wantLabels := []string{actionSigningLabel}
	if hint != nil {
		wantLabels = []string{authorizationSigningLabel, actionSigningLabel}
	}

	if len(plan.Requests) != len(wantLabels) {
		return fmt.Errorf("%w: this sponsored payment signs %d request(s), got %d",
			chain.ErrSignatureCountMismatch, len(wantLabels), len(plan.Requests))
	}

	for idx, want := range wantLabels {
		if plan.Requests[idx].Label != want {
			return fmt.Errorf("%w: signing request %d is not labelled %q", chain.ErrPlanMismatch, idx, want)
		}
	}

	err := chain.CheckCoverage(plan, sigs)
	if err != nil {
		return fmt.Errorf("checking signature coverage: %w", err)
	}

	return nil
}

// assembleSponsoredAuthorization is assembleSponsored's own continuation
// when the sponsored payment carries a fresh installation authorization:
// plan.Requests[0] (verifySponsoredPlanShape has already pinned its label
// and position) must answer the same tuple SigHash finishSponsoredAction's
// caller built the plan from -- recomputed here independently of plan, the
// same digest-agreement discipline every other path in this file holds --
// before the signature is attached.
func assembleSponsoredAuthorization(plan chain.SigningPlan, sigs []chain.Signature, t TxIntent) (
	AuthorizationTuple, error) {
	authRequest := plan.Requests[0]

	unsignedAuth := buildSponsoredAuthorizationTuple(t)
	wantAuthDigest := unsignedAuth.SigHash()

	gotAuthDigest, err := requestDigest(authRequest)
	if err != nil {
		return AuthorizationTuple{}, err
	}

	if gotAuthDigest != wantAuthDigest {
		return AuthorizationTuple{}, fmt.Errorf(
			"%w: the intent's own installation authorization digest does not equal the plan's -- "+
				"Assemble was not given the intent Prepare built this plan for",
			chain.ErrPlanMismatch)
	}

	return attachAuthorizationSignature(unsignedAuth, plan.Account, wantAuthDigest, sigByIndex(sigs, authRequest.Index))
}

// sigByIndex returns the DER signature bytes sigs carries for index --
// exactly one, once chain.CheckCoverage has already confirmed sigs answers
// plan.Requests one-to-one by index.
func sigByIndex(sigs []chain.Signature, index int) []byte {
	for _, sig := range sigs {
		if sig.Index == index {
			return sig.Value
		}
	}

	return nil // unreachable once CheckCoverage has passed
}

// attachAuthorizationSignature builds tuple's own signature from der --
// secp256k1.RecoverableSignature, the same primitive every EVM signature in
// this package goes through -- and cross-checks it independently: the
// tuple's own Authority must recover the account's address, the same
// "verify what comes out, not merely what went in" discipline
// attachSignature holds for an assembled EIP-1559 transaction.
func attachAuthorizationSignature(tuple AuthorizationTuple, acc chain.Account, digest [32]byte, sigDER []byte) (
	AuthorizationTuple, error) {
	sig, err := secp256k1.RecoverableSignature(acc.PublicKey, digest, sigDER)
	if err != nil {
		return AuthorizationTuple{}, fmt.Errorf("%w: building the authorization tuple's recoverable signature: %w",
			chain.ErrAssemblyFailed, err)
	}

	tuple.YParity = sig[2*signatureComponentBytes]
	copy(tuple.R[:], sig[:signatureComponentBytes])
	copy(tuple.S[:], sig[signatureComponentBytes:2*signatureComponentBytes])

	authority, err := tuple.Authority()
	if err != nil {
		return AuthorizationTuple{}, fmt.Errorf("%w: recovering the authorization tuple's authority: %w",
			chain.ErrAssemblyFailed, err)
	}

	wantAddr, err := DeriveAddress(acc)
	if err != nil {
		return AuthorizationTuple{}, err
	}

	// Neither side goes through normalizeAddress: both are EIP-55 forms this
	// process just computed -- Authority() returns go-ethereum's own
	// Address.Hex(), DeriveAddress this package's own checksum -- so the
	// comparison is the same verbatim one attachSignature makes just below
	// for an assembled transaction's recovered sender. normalizeAddress is
	// for the other kind of address: one that arrived from somewhere.
	if authority != wantAddr {
		return AuthorizationTuple{}, fmt.Errorf(
			"%w: the authorization tuple's recovered authority %s does not match the account's own address %s",
			chain.ErrPlanMismatch, authority, wantAddr)
	}

	return tuple, nil
}

// attachSignature attaches DER converted to R||S||V, then independently recovers
// the completed transaction's sender. This checks the assembled bytes, not just
// the original digest, and catches signature assembly mistakes.
//
// unsigned may be a DynamicFeeTx or a SetCodeTx. Both pass through the same
// types.NewTx construction and sender recovery.
func attachSignature(unsigned types.TxData, signer types.Signer, acc chain.Account,
	digest [32]byte, sigDER []byte) (*types.Transaction, error) {
	// Enforce low-S, verify against the key and digest, and recover parity.
	sigBytes, err := secp256k1.RecoverableSignature(acc.PublicKey, digest, sigDER)
	if err != nil {
		return nil, fmt.Errorf("%w: building the recoverable signature form: %w",
			chain.ErrAssemblyFailed, err)
	}

	signedTx, err := types.NewTx(unsigned).WithSignature(signer, sigBytes[:])
	if err != nil {
		return nil, fmt.Errorf("%w: attaching signature to the transaction: %w", chain.ErrAssemblyFailed, err)
	}

	sender, err := types.Sender(signer, signedTx)
	if err != nil {
		return nil, fmt.Errorf("%w: recovering the sender of the assembled transaction: %w",
			chain.ErrAssemblyFailed, err)
	}

	wantAddr, err := DeriveAddress(acc)
	if err != nil {
		return nil, err
	}

	if sender.Hex() != wantAddr {
		return nil, fmt.Errorf("%w: the assembled transaction's sender %s does not match the plan's account %s",
			chain.ErrPlanMismatch, sender.Hex(), wantAddr)
	}

	return signedTx, nil
}

// requestDigest returns req.Message as the fixed-size digest a family
// signature recovery needs. EVM's SigningRequest.Message is always
// Prepare's own 32-byte keccak256 output, so a length other than 32 here
// means the plan was not the one this package produced.
func requestDigest(req chain.SigningRequest) ([32]byte, error) {
	if len(req.Message) != signatureComponentBytes {
		return [32]byte{}, fmt.Errorf("%w: signing request message has length %d, want %d",
			chain.ErrIntentInvalid, len(req.Message), signatureComponentBytes)
	}

	return [32]byte(req.Message), nil
}
