package evm

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
	"github.com/vilna-io/vks-core/chain"
)

// signingLabel identifies self-paid transaction signatures.
const signingLabel = "transaction"

// authorizationSigningLabel identifies an EIP-7702 authorization SigHash:
// the sole request for revocation, or the first request for installation.
const authorizationSigningLabel = "authorization"

// actionSigningLabel identifies the HandleOps EIP-712 digest, after any
// installation authorization. It is not an EIP-1559 transaction hash.
const actionSigningLabel = "action"

// Prepare validates the account and intent, then derives the signing plan for
// its transaction, authorization or sponsored action. The plan retains the
// account needed for signature verification and assembly.
func Prepare(acc chain.Account, i chain.Intent) (chain.SigningPlan, error) {
	p, err := prepareIntent(acc, i)
	if err != nil {
		return chain.SigningPlan{}, err
	}

	return p.plan, nil
}

// prepared is everything one valid intent determines: the decoded payload,
// the transaction rebuilt from it, the decoded ingredient (envelope actions
// only), and the plan whose digest(s) a signature answers. Prepare hands
// back the plan alone; View needs all four.
//
// tx is a DynamicFeeTx or SetCodeTx for transaction-producing actions, and nil
// for revocation and sponsored payments, which produce ingredients instead.
type prepared struct {
	intent     TxIntent
	tx         types.TxData
	ingredient Ingredient // populated only for sponsor_envelope/sponsor_delegation; zero value otherwise
	plan       chain.SigningPlan
}

// prepareIntent is shared by Prepare and View so displayed fields and signing
// requests come from the same validated reconstruction.
func prepareIntent(acc chain.Account, i chain.Intent) (prepared, error) {
	err := admitAccount(acc, i.ChainGID)
	if err != nil {
		return prepared{}, err
	}

	err = validateAccount(acc)
	if err != nil {
		return prepared{}, err
	}

	t, err := rebuildTransaction(i)
	if err != nil {
		return prepared{}, err
	}

	switch {
	case t.Action == ActionDelegation:
		return prepareDelegationPlan(acc, t), nil
	case t.Action == ActionSponsorEnvelope || t.Action == ActionSponsorDelegation:
		return prepareEnvelopePlan(acc, t)
	case t.Payment.Sponsored != nil:
		return prepareSponsoredPlan(acc, t)
	default:
		return preparePaidTransactionPlan(acc, t)
	}
}

// transactionSigner supplies the same go-ethereum encoding and signing rules
// for preparation and assembly of type-2 and type-4 transactions.
func transactionSigner(chainID uint64) types.Signer {
	return types.LatestSignerForChainID(new(big.Int).SetUint64(chainID))
}

// preparePaidTransactionPlan handles self-paid actions: it builds the
// EIP-1559 transaction t describes, then names its
// signing hash -- keccak256(0x02 || rlp(payload)) -- the single
// SigningRequest labelled "transaction".
func preparePaidTransactionPlan(acc chain.Account, t TxIntent) (prepared, error) {
	tx, err := finishPaidTransaction(t)
	if err != nil {
		return prepared{}, err
	}

	hash := transactionSigner(t.ChainID).Hash(types.NewTx(tx))

	return prepared{
		intent:     t,
		tx:         tx,
		ingredient: Ingredient{Action: nil, Authorization: nil},
		plan: chain.SigningPlan{
			Account: acc,
			Requests: []chain.SigningRequest{
				{Index: 0, Message: hash[:], Label: signingLabel},
			},
		},
	}, nil
}

// prepareDelegationPlan is prepareIntent's continuation for
// Action.Delegation: it builds the revocation's own authorization tuple
// (buildAuthorizationTuple, always the zero delegate) and names its
// SigHash the single SigningRequest labelled "authorization" -- there is no
// transaction to build, and no error this step can return: t.ChainID
// already agreed with i.ChainGID (checkChainGIDAgreement, inside
// rebuildTransaction) before this function ever runs, and buildAuthorizationTuple
// performs no validation of its own beyond that.
func prepareDelegationPlan(acc chain.Account, t TxIntent) prepared {
	tuple := buildAuthorizationTuple(t)
	hash := tuple.SigHash()

	return prepared{
		intent:     t,
		tx:         nil,
		ingredient: Ingredient{Action: nil, Authorization: nil},
		plan: chain.SigningPlan{
			Account: acc,
			Requests: []chain.SigningRequest{
				{Index: 0, Message: hash[:], Label: authorizationSigningLabel},
			},
		},
	}
}

// buildAuthorizationTuple derives a revocation from the chain ID and nonce.
// The delegate is always zero; signature fields remain unset until assembly.
func buildAuthorizationTuple(t TxIntent) AuthorizationTuple {
	return AuthorizationTuple{
		ChainID: t.ChainID, Delegate: zeroAddress, Nonce: t.AccountNonce,
		YParity: 0, R: [32]byte{}, S: [32]byte{},
	}
}

// prepareSponsoredPlan validates the action, then requests the optional
// installation authorization first and the HandleOps digest last.
func prepareSponsoredPlan(acc chain.Account, t TxIntent) (prepared, error) {
	action, err := finishSponsoredAction(acc, t)
	if err != nil {
		return prepared{}, err
	}

	var requests []chain.SigningRequest

	if t.Payment.Sponsored.Authorization != nil {
		tuple := buildSponsoredAuthorizationTuple(t)
		hash := tuple.SigHash()

		requests = append(requests, chain.SigningRequest{
			Index: len(requests), Message: hash[:], Label: authorizationSigningLabel,
		})
	}

	requests = append(requests, chain.SigningRequest{
		Index: len(requests), Message: action.digest[:], Label: actionSigningLabel,
	})

	return prepared{
		intent:     t,
		tx:         nil,
		ingredient: Ingredient{Action: nil, Authorization: nil},
		plan:       chain.SigningPlan{Account: acc, Requests: requests},
	}, nil
}

// buildSponsoredAuthorizationTuple builds the unsigned skeleton of a
// sponsored payment's own installation authorization tuple: the delegate
// and account nonce the payload's own Authorization hint names, chain id
// from the payload itself -- YParity, R and S left zero, the same
// convention buildAuthorizationTuple's revocation form holds (they are what
// a signature answers SigHash with, not an input to computing it). Callers
// own the precondition that t.Payment.Sponsored.Authorization is non-nil;
// both of this function's own callers (prepareSponsoredPlan,
// assembleSponsored) check that first.
func buildSponsoredAuthorizationTuple(t TxIntent) AuthorizationTuple {
	auth := t.Payment.Sponsored.Authorization

	return AuthorizationTuple{
		ChainID: t.ChainID, Delegate: auth.Delegate, Nonce: auth.AccountNonce,
		YParity: 0, R: [32]byte{}, S: [32]byte{},
	}
}

// sponsoredAction carries everything a sponsored payment's own ceremony
// needs beyond the shared TxIntent checks: the packed userOps call and the
// EIP-712 digest the action's own signature answers. Both prepareSponsoredPlan
// and assembleSponsored build it from t through finishSponsoredAction, the
// same discipline finishPaidTransaction already holds for a self-paid
// transaction's digest -- so a plan built for one sponsored intent can
// never be assembled against a different one without the digest comparison
// catching it.
type sponsoredAction struct {
	userOps []byte
	digest  [32]byte
}

// finishSponsoredAction requires a supported delegate on the chain, a matching
// installation hint when present, and a valid sponsor distinct from the account.
// Addresses are normalized before comparison. Only then are userOps and its
// HandleOps digest constructed.
func finishSponsoredAction(acc chain.Account, t TxIntent) (sponsoredAction, error) {
	sponsored := t.Payment.Sponsored

	delegate, ok := DelegateFor(t.ChainID)
	if !ok {
		return sponsoredAction{}, fmt.Errorf(
			"%w: chain id %d has no configured delegate; a sponsored payment needs one",
			chain.ErrIntentInvalid, t.ChainID)
	}

	err := checkAuthorizationDelegate(sponsored.Authorization, delegate, t.ChainID)
	if err != nil {
		return sponsoredAction{}, err
	}

	accountAddr, err := DeriveAddress(acc)
	if err != nil {
		return sponsoredAction{}, err
	}

	err = checkSponsorNotSelf(sponsored.Sponsor, accountAddr)
	if err != nil {
		return sponsoredAction{}, err
	}

	fields, err := actionTransactionFields(t)
	if err != nil {
		return sponsoredAction{}, err
	}

	userOps := PackUserOp(fields.to.Hex(), fields.value, fields.data)
	digest := HandleOpsDigest(t.ChainID, accountAddr, userOps, sponsored.DelegateNonce, sponsored.Sponsor)

	return sponsoredAction{userOps: userOps, digest: digest}, nil
}

// checkAuthorizationDelegate refuses an installation hint whose own
// delegate does not equal chainDelegate's address, compared through
// normalizeAddress rather than as strings. A nil hint (the account already
// carries the chain's delegate) passes without comparing anything.
func checkAuthorizationDelegate(hint *Authorization, chainDelegate DelegateEntry, chainID uint64) error {
	if hint == nil {
		return nil
	}

	wantDelegate, err := normalizedTableDelegate(chainDelegate, chainID)
	if err != nil {
		return err
	}

	gotDelegate, err := normalizeAddress(hint.Delegate)
	if err != nil {
		return fmt.Errorf("%w: authorization delegate: %w", chain.ErrIntentInvalid, err)
	}

	if gotDelegate != wantDelegate {
		return fmt.Errorf("%w: authorization delegate %s does not match chain id %d's own delegate %s",
			chain.ErrIntentInvalid, hint.Delegate, chainID, chainDelegate.Address)
	}

	return nil
}

// normalizedTableDelegate returns entry's own address in the EIP-55 form
// every delegate comparison in this package makes -- a sponsored payment's
// installation hint (checkAuthorizationDelegate) and a sponsor's own envelope
// tuple (checkEnvelopeAuthorizationDelegate) both compare against it, and
// both used to normalise it themselves with the identical refusal. The table
// is hand-written source (delegate.go), which is exactly why its rows are
// normalised rather than trusted verbatim -- TestDelegateTableIsChecksummed
// pins the same invariant from the other side.
func normalizedTableDelegate(entry DelegateEntry, chainID uint64) (string, error) {
	addr, err := normalizeAddress(entry.Address)
	if err != nil {
		return "", fmt.Errorf("%w: normalising chain id %d's own delegate address: %w",
			chain.ErrIntentInvalid, chainID, err)
	}

	return addr, nil
}

// checkSponsorNotSelf rejects malformed addresses and self-sponsoring.
// sponsor comes from untrusted input and must be normalized; accountAddr is
// already the checksummed output of DeriveAddress.
func checkSponsorNotSelf(sponsor, accountAddr string) error {
	sponsorAddr, err := normalizeAddress(sponsor)
	if err != nil {
		return fmt.Errorf("%w: sponsor: %w", chain.ErrIntentInvalid, err)
	}

	if sponsorAddr == accountAddr {
		return fmt.Errorf("%w: sponsor must not be the account's own address (self-sponsoring is refused by design)",
			chain.ErrIntentInvalid)
	}

	return nil
}

// prepareEnvelopePlan validates the envelope and requests its EIP-1559 or
// EIP-7702 transaction hash under the "transaction" label.
func prepareEnvelopePlan(acc chain.Account, t TxIntent) (prepared, error) {
	env, err := finishEnvelope(acc, t)
	if err != nil {
		return prepared{}, err
	}

	hash := transactionSigner(t.ChainID).Hash(types.NewTx(env.tx))

	return prepared{
		intent:     t,
		tx:         env.tx,
		ingredient: env.ingredient,
		plan: chain.SigningPlan{
			Account:  acc,
			Requests: []chain.SigningRequest{{Index: 0, Message: hash[:], Label: signingLabel}},
		},
	}, nil
}

// envelopeTx contains the validated ingredient and rebuilt transaction.
// Sharing this construction between preparation and assembly makes digest
// comparison reject a plan assembled against a different envelope.
type envelopeTx struct {
	ingredient Ingredient
	tx         types.TxData
}

// finishEnvelope validates the signed ingredient, source/payer binding,
// authorization and gas fields, then locally builds a zero-value transaction.
// The inner call is opaque: only its packed framing is interpreted here.
func finishEnvelope(acc chain.Account, t TxIntent) (envelopeTx, error) {
	ingredient, err := DecodeIngredient(t.Ingredient)
	if err != nil {
		return envelopeTx{}, err
	}

	err = checkEnvelopeIngredientPresence(t.Action, ingredient)
	if err != nil {
		return envelopeTx{}, err
	}

	sponsorAddr, err := DeriveAddress(acc)
	if err != nil {
		return envelopeTx{}, err
	}

	toAddr, err := checkEnvelopeToNotSelf(t.To, sponsorAddr)
	if err != nil {
		return envelopeTx{}, err
	}

	err = checkEnvelopeCarriedAction(t.ChainID, toAddr, sponsorAddr, ingredient.Action)
	if err != nil {
		return envelopeTx{}, err
	}

	err = checkEnvelopeTuple(t.Action, t.ChainID, toAddr, ingredient.Authorization)
	if err != nil {
		return envelopeTx{}, err
	}

	err = checkEnvelopeGas(t.Payment.Self)
	if err != nil {
		return envelopeTx{}, err
	}

	tx, err := buildEnvelopeTx(t, ingredient)
	if err != nil {
		return envelopeTx{}, err
	}

	return envelopeTx{ingredient: ingredient, tx: tx}, nil
}

// checkEnvelopeCarriedAction binds the exact signed bytes to source and payer
// before checking their framing. Sponsor delegation carries no action signature.
func checkEnvelopeCarriedAction(chainID uint64, toAddr, sponsorAddr string, action *ActionSignature) error {
	if action == nil {
		return nil
	}

	err := checkEnvelopeActionRecoversTo(chainID, toAddr, sponsorAddr, *action)
	if err != nil {
		return err
	}

	return validatePackedUserOp(action.UserOps)
}

// checkEnvelopeTuple validates a carried authorization when present. Earlier
// ingredient-presence checks determine whether a tuple is mandatory.
func checkEnvelopeTuple(action Action, chainID uint64, toAddr string, tuple *AuthorizationTuple) error {
	if tuple == nil {
		return nil
	}

	return checkEnvelopeAuthorization(action, chainID, toAddr, *tuple)
}

// checkEnvelopeGas requires self payment, a nonzero gas limit and a priority fee
// no greater than the fee cap. Envelope value is fixed at zero by buildEnvelopeTx.
func checkEnvelopeGas(self *SelfPayment) error {
	if self == nil {
		return fmt.Errorf("%w: payment must carry a self payment", chain.ErrIntentInvalid)
	}

	if self.GasLimit == 0 {
		return fmt.Errorf("%w: gas limit must not be zero", chain.ErrIntentInvalid)
	}

	_, err := parseFeeAmounts(self)

	return err
}

// checkEnvelopeIngredientPresence requires an action signature for a sponsored
// action, or an authorization without an action signature for revocation.
func checkEnvelopeIngredientPresence(action Action, ingredient Ingredient) error {
	if action == ActionSponsorEnvelope {
		if ingredient.Action == nil {
			return fmt.Errorf(
				"%w: sponsor_envelope's ingredient must carry an action signature",
				chain.ErrIntentInvalid,
			)
		}

		return nil
	}

	// action == ActionSponsorDelegation: finishEnvelope's only other caller.
	if ingredient.Action != nil {
		return fmt.Errorf(
			"%w: sponsor_delegation's ingredient must not carry an action signature",
			chain.ErrIntentInvalid,
		)
	}

	if ingredient.Authorization == nil {
		return fmt.Errorf(
			"%w: sponsor_delegation's ingredient must carry an authorization tuple",
			chain.ErrIntentInvalid,
		)
	}

	return nil
}

// checkEnvelopeToNotSelf normalizes the target and rejects self-sponsoring.
// sponsorAddr is already the checksummed output of DeriveAddress.
func checkEnvelopeToNotSelf(to, sponsorAddr string) (string, error) {
	if !isHexAddress(to) {
		return "", fmt.Errorf(`%w: to must be "0x" followed by 40 hex characters, got %q`, chain.ErrIntentInvalid, to)
	}

	normalizedTo, err := normalizeAddress(to)
	if err != nil {
		return "", fmt.Errorf("%w: to: %w", chain.ErrIntentInvalid, err)
	}

	if normalizedTo == sponsorAddr {
		return "", fmt.Errorf("%w: to must not equal the sponsor's own address (self-sponsoring is refused by design)",
			chain.ErrIntentInvalid)
	}

	return normalizedTo, nil
}

// checkEnvelopeActionRecoversTo recomputes the digest using the derived sponsor
// address and requires signature recovery to the sponsored account. It requires
// an ingredient already checked by DecodeIngredient, including its low-S bound.
func checkEnvelopeActionRecoversTo(chainID uint64, toAddr, sponsorAddr string, action ActionSignature) error {
	digest := HandleOpsDigest(chainID, toAddr, action.UserOps, action.DelegateNonce, sponsorAddr)

	recovered, err := recoverAddress(digest, action.R, action.VS)
	if err != nil {
		return fmt.Errorf("%w: recovering the action signature's own signer: %w", chain.ErrIntentInvalid, err)
	}

	normalizedRecovered, err := normalizeAddress(recovered)
	if err != nil {
		return fmt.Errorf("%w: normalising the recovered signer: %w", chain.ErrIntentInvalid, err)
	}

	if normalizedRecovered != toAddr {
		return fmt.Errorf(
			"%w: the ingredient's action signature does not recover to's own address",
			chain.ErrIntentInvalid,
		)
	}

	return nil
}

// recoverAddress recovers the EIP-55 checksummed address that produced
// signature (r, s) with recovery parity v = vs's own top bit over digest.
// It goes through go-ethereum's own secp256k1 recovery (crypto.SigToPub),
// the same road AuthorizationTuple.Authority already takes for an EIP-7702
// tuple (authorization.go, via types.SetCodeAuthorization), applied here to
// the compact action signature this package's own ingredient codec carries.
//
// This is deliberately not secp256k1.RecoverParity or
// secp256k1.RecoverableSignature, this package's own dcrd-backed
// primitives: both require the expected public key up front, to confirm a
// candidate recovery against -- exactly right when Assemble already knows
// whose signature it is attaching, exactly wrong here. An envelope's own
// check has no expected key at all going in; the recovered address IS the
// answer to "whose signature is this", compared only afterwards against to.
func recoverAddress(digest [32]byte, sigR, vs [32]byte) (string, error) {
	parity := vs[0] >> compactSigParityBit

	s := vs
	s[0] &^= 1 << compactSigParityBit

	sig := make([]byte, 0, recoverableSigLen)
	sig = append(sig, sigR[:]...)
	sig = append(sig, s[:]...)
	sig = append(sig, parity)

	pub, err := crypto.SigToPub(digest[:], sig)
	if err != nil {
		return "", fmt.Errorf("recovering the public key: %w", err)
	}

	return crypto.PubkeyToAddress(*pub).Hex(), nil
}

// recoverableSigLen is the width, in bytes, of the R||S||V form
// recoverAddress builds for crypto.SigToPub -- two 32-byte components and
// one parity byte, the same width secp256k1.RecoverableSignature's own
// output carries.
const recoverableSigLen = 2*signatureComponentBytes + 1

// checkEnvelopeAuthorization checks canonical nonce/chain bounds, matching chain
// ID, the allowed installation delegate or zero revocation target, and recovery
// to the sponsored account.
//
// Reject out-of-range nonces rather than relying on a node, which may skip an
// authorization while executing the rest of the transaction. Repeat the decoder
// bounds here so alternate tuple construction cannot bypass them.
func checkEnvelopeAuthorization(action Action, chainID uint64, toAddr string, tuple AuthorizationTuple) error {
	err := checkAuthorizationTuple(uint64(tuple.YParity), tuple.Nonce)
	if err != nil {
		return err
	}

	err = checkCanonicalValue(tuple.ChainID, "authorization.chain_id")
	if err != nil {
		return err
	}

	if tuple.ChainID != chainID {
		return fmt.Errorf("%w: authorization tuple's chain id %d does not match the envelope's own chain id %d",
			chain.ErrIntentInvalid, tuple.ChainID, chainID)
	}

	err = checkEnvelopeAuthorizationDelegate(action, chainID, tuple.Delegate)
	if err != nil {
		return err
	}

	authority, err := tuple.Authority()
	if err != nil {
		return fmt.Errorf("%w: recovering the authorization tuple's authority: %w", chain.ErrIntentInvalid, err)
	}

	normalizedAuthority, err := normalizeAddress(authority)
	if err != nil {
		return fmt.Errorf("%w: normalising the recovered authority: %w", chain.ErrIntentInvalid, err)
	}

	if normalizedAuthority != toAddr {
		return fmt.Errorf(
			"%w: the authorization tuple's authority does not match to's own address",
			chain.ErrIntentInvalid,
		)
	}

	return nil
}

// checkEnvelopeAuthorizationDelegate requires the configured chain delegate
// for sponsor_envelope and the zero address for sponsor_delegation.
func checkEnvelopeAuthorizationDelegate(action Action, chainID uint64, rawDelegate string) error {
	gotDelegate, err := normalizeAddress(rawDelegate)
	if err != nil {
		return fmt.Errorf("%w: authorization tuple's delegate: %w", chain.ErrIntentInvalid, err)
	}

	if action == ActionSponsorEnvelope {
		delegate, ok := DelegateFor(chainID)
		if !ok {
			return fmt.Errorf("%w: chain id %d has no configured delegate", chain.ErrIntentInvalid, chainID)
		}

		var wantDelegate string

		wantDelegate, err = normalizedTableDelegate(delegate, chainID)
		if err != nil {
			return err
		}

		if gotDelegate != wantDelegate {
			return fmt.Errorf("%w: authorization tuple's delegate does not match chain id %d's own delegate",
				chain.ErrIntentInvalid, chainID)
		}

		return nil
	}

	// action == ActionSponsorDelegation: finishEnvelope's only other caller.
	// zeroAddress is compared verbatim rather than through normalizeAddress:
	// it carries no letter for a checksum to case at all, so the EIP-55 form
	// of it is the constant itself.
	if gotDelegate != zeroAddress {
		return fmt.Errorf("%w: sponsor_delegation's authorization tuple must name the zero delegate",
			chain.ErrIntentInvalid)
	}

	return nil
}

// buildEnvelopeTx uses SetCodeTx when an authorization is present, otherwise
// DynamicFeeTx; a type-4 transaction must not have an empty authorization list.
// Gas fields have already been validated. Sponsored actions carry handleOps
// calldata; revocation has no calldata. Envelope value is always zero.
func buildEnvelopeTx(t TxIntent, ingredient Ingredient) (types.TxData, error) {
	self := t.Payment.Self // non-nil and already validated: the caller (finishEnvelope) checked both

	fees, err := parseFeeAmounts(self)
	if err != nil {
		return nil, err
	}

	to := common.HexToAddress(t.To)

	var data []byte
	if ingredient.Action != nil {
		data = HandleOpsCalldata(ingredient.Action.UserOps, ingredient.Action.R, ingredient.Action.VS)
	}

	if ingredient.Authorization != nil {
		return &types.SetCodeTx{
			ChainID:    uint256.NewInt(t.ChainID),
			Nonce:      self.Nonce,
			GasTipCap:  uint256.MustFromBig(fees.tipCap),
			GasFeeCap:  uint256.MustFromBig(fees.feeCap),
			Gas:        self.GasLimit,
			To:         to,
			Value:      uint256.NewInt(0),
			Data:       data,
			AccessList: nil,
			AuthList:   []types.SetCodeAuthorization{ingredient.Authorization.setCodeAuthorization()},
			V:          nil, R: nil, S: nil,
		}, nil
	}

	return &types.DynamicFeeTx{
		ChainID:    new(big.Int).SetUint64(t.ChainID),
		Nonce:      self.Nonce,
		GasTipCap:  fees.tipCap,
		GasFeeCap:  fees.feeCap,
		Gas:        self.GasLimit,
		To:         &to,
		Value:      big.NewInt(0),
		Data:       data,
		AccessList: nil,
		V:          nil, R: nil, S: nil,
	}, nil
}

// rebuildTransaction runs the checks every intent this package prepares
// shares, before anything action-specific is built from it, in the order a
// reader meets them: i.Kind must be one this family declares in Actions()
// (a kind this family does not know at all is refused before the payload
// is even decoded, exactly as it was refused when this package had only
// one action); the payload must decode; the decoded payload's own action
// must agree with i.Kind (as the wrapper's chain ID must agree with the payload:
// otherwise an untrusted caller could wrap an
// erc20_approve payload in an intent claiming "transfer" and a manager
// reading only i.Kind would never see the disagreement); the payload's
// numeric chain id must agree with i.ChainGID; and that chain id
// must not be zero. Prepare, View and Assemble all call this one function
// rather than repeating these checks by hand, so a hostile intent is
// refused identically by every entry point.
//
// The zero-chain-id check lives here, not in buildDynamicFeeTx, because it
// is not a fact about a transaction -- it is a fact about the payload every
// action shares: checkChainGIDAgreement alone
// does not exclude it, since chain.AdmitAccount's network door admits
// "eip155:0" (EVM's Networks() answers an empty References list, a
// deliberate wildcard for "any eip155 reference"), so a wrapper naming
// "eip155:0" over a chain-id-0 payload agrees with itself and would
// otherwise reach a signing plan. EIP-7702 gives chain_id 0 in an
// authorization tuple a standardised meaning -- valid on every chain, not
// only the one the wrapper claims -- which is exactly the shape
// Action.Delegation's own tuple carries (buildAuthorizationTuple) and
// which a sponsored payment's own installation tuple
// (buildSponsoredAuthorizationTuple, a real delegate rather than the zero
// address) carries too: refusing it once here protects every action
// uniformly, not only the three that build a transaction.
//
// What a caller builds from the decoded payload -- finishPaidTransaction
// for a self-paid transaction, finishSponsoredAction for a sponsored one,
// buildAuthorizationTuple for Action.Delegation, finishEnvelope for the
// sponsor's two envelope actions -- is the caller's own
// dispatch: the four shapes share no payment check and no builder, so
// this function stops at the checks they do share.
func rebuildTransaction(i chain.Intent) (TxIntent, error) {
	if !slices.Contains((Family{}).Actions(), i.Kind) {
		return TxIntent{}, chain.ErrKindUnsupported
	}

	t, err := DecodeIntent(i.Payload)
	if err != nil {
		return TxIntent{}, err
	}

	if i.Kind != t.Action.Kind() {
		return TxIntent{}, fmt.Errorf("%w: intent kind %q does not match the payload's own action %q",
			chain.ErrIntentInvalid, i.Kind, t.Action)
	}

	err = checkChainGIDAgreement(i.ChainGID, t.ChainID)
	if err != nil {
		return TxIntent{}, err
	}

	if t.ChainID == 0 {
		return TxIntent{}, fmt.Errorf("%w: chain id must not be zero", chain.ErrIntentInvalid)
	}

	return t, nil
}

// finishPaidTransaction is rebuildTransaction's continuation for a
// self-paid transaction (transfer, erc20_transfer, erc20_approve): it
// builds the EIP-1559 transaction t describes. Neither Action.Delegation
// nor a sponsored payment ever reaches this function -- prepareIntent
// routes them to prepareDelegationPlan and prepareSponsoredPlan instead --
// and it would fail "payment must carry a self payment" as loudly as any
// other malformed payload if either ever did.
func finishPaidTransaction(t TxIntent) (*types.DynamicFeeTx, error) {
	if t.Payment.Self == nil {
		return nil, fmt.Errorf("%w: payment must carry a self payment", chain.ErrIntentInvalid)
	}

	return buildDynamicFeeTx(t)
}

// checkChainGIDAgreement rejects a payload whose numeric chain id does not
// match the CAIP-2 chain_gid the caller declared for the intent. The digest
// a signature commits to comes only from the payload's numeric chain id, so
// letting a caller's chain_gid silently override or bypass that would let a
// caller collect a signature for one network while displaying another.
// It answers only the agreement question and sees only admitted
// chain ids: admission (admitAccount) runs first on every door and refuses
// an empty chainGID like any other id outside the account's networks, so
// this comparison handles only admitted chain IDs.
//
// A payload/wrapper disagreement returns ErrIntentInvalid. An unsupported
// network instead returns ErrChainGIDUnsupported during admission.
//
// The comparison is exact string equality against a canonically formatted
// "eip155:<decimal>": this alone refuses every malformed or mismatched
// form -- a missing reference ("eip155:"), a non-numeric one ("eip155:abc"
// or "eip155:0x1"), a differently-padded one ("eip155:011155111"), a wrong
// namespace or its casing ("EIP155:1", "bip122:1") -- without parsing the
// candidate at all, because none of them can ever equal the one string this
// function computes from the payload's own uint64.
func checkChainGIDAgreement(chainGID string, payloadChainID uint64) error {
	want := fmt.Sprintf("eip155:%d", payloadChainID)
	if chainGID != want {
		return fmt.Errorf("%w: intent chain id %q does not match the payload's chain id %d (%q)",
			chain.ErrIntentInvalid, chainGID, payloadChainID, want)
	}

	return nil
}

// validateAccount checks acc before the transaction it will end up in a
// plan or a view alongside is ever built. The check is the seam's shared
// chain.ValidateAccount: the suite must be the one the account's format
// derives from the protocol table (a Schnorr-suite account shares this
// curve with the ECDSA suite EVM needs, and only the exact comparison
// refuses it), and the public key must be a well-formed secp256k1 point.
// EVM's digest does not depend on the key at all, so nothing downstream
// would otherwise catch an account that cannot actually sign for this plan
// -- Prepare and View both call it.
func validateAccount(acc chain.Account) error {
	err := chain.ValidateAccount(acc)
	if err != nil {
		return fmt.Errorf("validating the account: %w", err)
	}

	return nil
}

// admitAccount applies the shared format and network gate before account
// validation, including when callers bypass Set.Resolve.
func admitAccount(acc chain.Account, chainGID string) error {
	//nolint:wrapcheck // the gate's error is the seam's own complete refusal; this binding forwards it verbatim so every door answers identically
	return chain.AdmitAccount(Family{}, acc, chainGID)
}

// buildDynamicFeeTx validates t and returns the EIP-1559 transaction it
// describes. Every check runs before the transaction exists, so an invalid
// intent never reaches go-ethereum's RLP or signing machinery. t.ChainID
// being nonzero is rebuildTransaction's own check, not this function's: it
// applies to every action rebuildTransaction decodes, not only the three
// this function builds a transaction for.
func buildDynamicFeeTx(t TxIntent) (*types.DynamicFeeTx, error) {
	self := t.Payment.Self // non-nil: the caller (finishPaidTransaction) already checked

	if self.GasLimit == 0 {
		return nil, fmt.Errorf("%w: gas limit must not be zero", chain.ErrIntentInvalid)
	}

	fees, err := parseFeeAmounts(self)
	if err != nil {
		return nil, err
	}

	fields, err := actionTransactionFields(t)
	if err != nil {
		return nil, err
	}

	return &types.DynamicFeeTx{
		ChainID:    new(big.Int).SetUint64(t.ChainID),
		Nonce:      self.Nonce,
		GasTipCap:  fees.tipCap,
		GasFeeCap:  fees.feeCap,
		Gas:        self.GasLimit,
		To:         &fields.to,
		Value:      fields.value,
		Data:       fields.data,
		AccessList: nil,
		V:          nil,
		R:          nil,
		S:          nil,
	}, nil
}

// actionFields carries buildDynamicFeeTx's per-action to/value/data
// together, so actionTransactionFields returns two values (itself, error)
// rather than four -- revive's function-result-limit caps a function at
// three.
type actionFields struct {
	to    common.Address
	value *big.Int
	data  []byte
}

// actionTransactionFields builds the to/value/data triple rebuildTransaction
// (by way of buildDynamicFeeTx) signs for t.Action:
//
//   - transfer: recipient and native amount, with empty calldata.
//   - contract_call: exact destination, native value and opaque calldata.
//   - erc20_transfer / erc20_approve: to is the TOKEN CONTRACT, value is
//     always zero -- the ERC-20 call carries no native value of its own --
//     and data is the ABI-encoded call this package's erc20.go builds.
//
// Every address is checked with isHexAddress and every amount with
// parseNonNegativeDecimal's 256-bit bound before either erc20.go function
// ever sees it: ERC20TransferCalldata and ERC20ApproveCalldata perform no
// validation themselves (their signature returns no error, per the
// interface map), so this function is where that validation must live.
func actionTransactionFields(t TxIntent) (actionFields, error) {
	switch t.Action {
	case ActionContractCall:
		fields, err := transferFields(t)
		if err != nil {
			return actionFields{}, err
		}
		fields.data = t.Data

		return fields, nil
	case ActionTransfer:
		return transferFields(t)
	case ActionERC20Transfer:
		return erc20TransferFields(t)
	case ActionERC20Approve:
		return erc20ApproveFields(t)
	case ActionDelegation, ActionSponsorEnvelope, ActionSponsorDelegation:
		// Unreachable: finishPaidTransaction is never called for
		// Action.Delegation (prepareIntent dispatches it to
		// prepareDelegationPlan instead), and the two envelope actions build
		// their own transaction through buildEnvelopeTx, so buildDynamicFeeTx
		// never reaches here for any of the three. Named explicitly (falling
		// through to the same refusal default gives) rather than left for
		// default alone to catch, so the exhaustive-switch check stays a live
		// promise about every Action this package names, not just the ones
		// this function happens to build a transaction for.
		fallthrough
	default:
		return actionFields{}, fmt.Errorf("%w: this package builds no transaction for action %q",
			chain.ErrKindUnsupported, t.Action)
	}
}

func transferFields(t TxIntent) (actionFields, error) {
	if t.To == "" {
		return actionFields{}, fmt.Errorf("%w: contract creation is not supported by this PoC: to must not be empty",
			chain.ErrIntentInvalid)
	}

	if !isHexAddress(t.To) {
		return actionFields{}, fmt.Errorf(`%w: to must be "0x" followed by 40 hex characters, got %q`,
			chain.ErrIntentInvalid, t.To)
	}

	value, err := parseNonNegativeDecimal("value", t.Value)
	if err != nil {
		return actionFields{}, err
	}

	return actionFields{to: common.HexToAddress(t.To), value: value, data: nil}, nil
}

func erc20TransferFields(t TxIntent) (actionFields, error) {
	if !isHexAddress(t.Token) {
		return actionFields{}, fmt.Errorf(`%w: token must be "0x" followed by 40 hex characters, got %q`,
			chain.ErrIntentInvalid, t.Token)
	}

	if !isHexAddress(t.To) {
		return actionFields{}, fmt.Errorf(`%w: to must be "0x" followed by 40 hex characters, got %q`,
			chain.ErrIntentInvalid, t.To)
	}

	amount, err := parseNonNegativeDecimal("amount", t.Amount)
	if err != nil {
		return actionFields{}, err
	}

	return actionFields{
		to:    common.HexToAddress(t.Token),
		value: big.NewInt(0),
		data:  ERC20TransferCalldata(t.To, amount),
	}, nil
}

func erc20ApproveFields(t TxIntent) (actionFields, error) {
	if !isHexAddress(t.Token) {
		return actionFields{}, fmt.Errorf(`%w: token must be "0x" followed by 40 hex characters, got %q`,
			chain.ErrIntentInvalid, t.Token)
	}

	if !isHexAddress(t.Spender) {
		return actionFields{}, fmt.Errorf(`%w: spender must be "0x" followed by 40 hex characters, got %q`,
			chain.ErrIntentInvalid, t.Spender)
	}

	amount, err := parseNonNegativeDecimal("amount", t.Amount)
	if err != nil {
		return actionFields{}, err
	}

	return actionFields{
		to:    common.HexToAddress(t.Token),
		value: big.NewInt(0),
		data:  ERC20ApproveCalldata(t.Spender, amount),
	}, nil
}

// paymentAmounts carries buildDynamicFeeTx's two parsed fee fields together,
// so parseFeeAmounts returns two values (itself, error) rather than three
// separate ones plus error.
type paymentAmounts struct {
	feeCap, tipCap *big.Int
}

// parseFeeAmounts parses self's two fee fields and checks the one relation
// between them buildDynamicFeeTx itself does not: the priority fee must not
// exceed the fee cap.
func parseFeeAmounts(self *SelfPayment) (paymentAmounts, error) {
	feeCap, err := parseNonNegativeDecimal("max_fee_per_gas", self.MaxFeePerGas)
	if err != nil {
		return paymentAmounts{}, err
	}

	tipCap, err := parseNonNegativeDecimal("max_priority_fee_per_gas", self.MaxPriorityFeePerGas)
	if err != nil {
		return paymentAmounts{}, err
	}

	if tipCap.Cmp(feeCap) > 0 {
		return paymentAmounts{}, fmt.Errorf("%w: max priority fee per gas exceeds max fee per gas",
			chain.ErrIntentInvalid)
	}

	return paymentAmounts{feeCap: feeCap, tipCap: tipCap}, nil
}

// decimalBase is the base parseNonNegativeDecimal parses with.
const decimalBase = 10

// weiBitLen bounds native and ERC-20 amounts to the EVM's uint256 word.
const weiBitLen = 256

// parseNonNegativeDecimal requires canonical base-10 uint256 spelling before
// parsing. SetString alone accepts aliases such as "+5" and "0005", which would
// give the same amount multiple canonical payloads and intent hashes.
func parseNonNegativeDecimal(field, v string) (*big.Int, error) {
	if !isCanonicalNonNegativeDecimal(v) {
		return nil, fmt.Errorf(
			"%w: %s must be the canonical base-10 spelling of a non-negative integer (no sign, no leading zeros), got %q",
			chain.ErrIntentInvalid,
			field,
			v,
		)
	}

	parsed, ok := new(big.Int).SetString(v, decimalBase)
	if !ok {
		return nil, fmt.Errorf("%w: %s must be a non-negative base-10 decimal string, got %q",
			chain.ErrIntentInvalid, field, v)
	}

	if parsed.BitLen() > weiBitLen {
		return nil, fmt.Errorf("%w: %s does not fit the EVM's 256-bit word (%d bits), got %q",
			chain.ErrIntentInvalid, field, parsed.BitLen(), v)
	}

	return parsed, nil
}

// isCanonicalNonNegativeDecimal reports whether v is the one canonical
// base-10 spelling of a non-negative integer: either exactly "0", or a
// nonzero digit followed by zero or more digits. No sign, no leading
// zeros, no digit separators, no whitespace.
func isCanonicalNonNegativeDecimal(v string) bool {
	if v == "0" {
		return true
	}

	if len(v) == 0 || v[0] < '1' || v[0] > '9' {
		return false
	}

	for i := 1; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}

	return true
}

// isHexAddress reports whether s is exactly "0x" followed by 40 hex
// characters. common.IsHexAddress is deliberately not used here: it also
// accepts a bare 40-character hex string with no "0x" prefix, which the
// validation table this function implements does not allow.
func isHexAddress(s string) bool {
	if len(s) != 42 || s[0] != '0' || s[1] != 'x' {
		return false
	}

	_, err := hex.DecodeString(s[2:])

	return err == nil
}
