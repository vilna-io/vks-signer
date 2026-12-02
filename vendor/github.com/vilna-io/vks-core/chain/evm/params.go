package evm

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/vilna-io/cryptostd/caip"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// SelfPayment is the gas an EOA pays for its own transaction: the fields
// every EIP-1559 transaction needs regardless of which action it carries.
// Amounts are decimal integer strings in wei.
type SelfPayment struct {
	Nonce                uint64
	GasLimit             uint64
	MaxFeePerGas         string // decimal integer, wei
	MaxPriorityFeePerGas string // decimal integer, wei
}

// Authorization is one EIP-7702 authorization tuple's payload half -- the
// delegate and the authorizing account's own nonce, the two fields a
// sponsor's transaction needs to know an authorization exists at all. The
// tuple itself (chain id, signature) is AuthorizationTuple, built and
// signed by Prepare's own sponsored path (buildSponsoredAuthorizationTuple,
// prepare.go) once a ceremony answers it.
type Authorization struct {
	Delegate     string
	AccountNonce uint64
}

// SponsoredPayment is what a sponsor's own transaction pays with, on
// behalf of an account this family's actions never charge gas to directly:
// Prepare's sponsored path (finishSponsoredAction) builds the HandleOps
// digest this payment's own ceremony signs, and Assemble turns the result
// into an Ingredient a sponsor's envelope (sponsor_envelope,
// sponsor_delegation) will later consume.
type SponsoredPayment struct {
	Sponsor       string
	DelegateNonce uint64
	Authorization *Authorization // nil when no authorization rides this payment
}

// Payment selects exactly one gas payer for transparent actions or contract
// calls. Delegation has no payment; sponsor envelopes carry SelfPayment directly.
type Payment struct {
	Self      *SelfPayment
	Sponsored *SponsoredPayment
}

// TransferParams is the structured transfer request NewIntent builds an
// intent from for Action.Transfer: this package's params type for a plain
// native-asset transfer, one of the family's three params implementations
// of chain.Params in wave 1.
//
// The chain id is deliberately absent: it comes from NewIntent's chainGID
// argument, which is what makes the wrapper and the payload unable to
// disagree about the network. What NewIntent validates beyond the chain id
// is only what its own DecodeIntent would refuse back (checkParamsShape):
// To being empty or a non-decimal Value encode fine and are Prepare's
// refusals, on the decoded value.
type TransferParams struct {
	To      string // "0x" + 40 hex
	Value   string // decimal string of the amount, wei
	Payment Payment
}

// Family reports the family these params belong to.
func (TransferParams) Family() protocol.Family { return protocol.FamilyEVM }

// Kind reports what the intent asks for: Action.Transfer.Kind().
func (TransferParams) Kind() protocol.IntentKind { return ActionTransfer.Kind() }

// Form reports the shape Assemble will eventually hand back: FormIngredient
// when the payment is sponsored (the assembled bytes are a codec a
// sponsor's envelope consumes, not a broadcast-ready transaction),
// FormTransaction otherwise.
func (p TransferParams) Form() chain.Form { return paymentForm(p.Payment) }

// ContractCallParams carries an opaque native-value call, with gas paid by
// the same self/sponsored union as transparent actions. Data is owned by the
// resulting intent; no ABI interpretation is performed.
type ContractCallParams struct {
	To      string
	Value   string
	Data    []byte
	Payment Payment
}

func (ContractCallParams) Family() protocol.Family   { return protocol.FamilyEVM }
func (ContractCallParams) Kind() protocol.IntentKind { return ActionContractCall.Kind() }
func (p ContractCallParams) Form() chain.Form        { return paymentForm(p.Payment) }

// ERC20TransferParams is the structured ERC-20 transfer(address,uint256)
// call NewIntent builds an intent from for Action.ERC20Transfer.
type ERC20TransferParams struct {
	Token   string // "0x" + 40 hex, the token contract
	To      string // "0x" + 40 hex, the transfer's recipient
	Amount  string // decimal string, the token's own smallest unit
	Payment Payment
}

func (ERC20TransferParams) Family() protocol.Family   { return protocol.FamilyEVM }
func (ERC20TransferParams) Kind() protocol.IntentKind { return ActionERC20Transfer.Kind() }
func (p ERC20TransferParams) Form() chain.Form        { return paymentForm(p.Payment) }

// ERC20ApproveParams is the structured ERC-20 approve(address,uint256) call
// NewIntent builds an intent from for Action.ERC20Approve.
type ERC20ApproveParams struct {
	Token   string // "0x" + 40 hex, the token contract
	Spender string // "0x" + 40 hex, the approval's spender
	Amount  string // decimal string, the token's own smallest unit
	Payment Payment
}

func (ERC20ApproveParams) Family() protocol.Family   { return protocol.FamilyEVM }
func (ERC20ApproveParams) Kind() protocol.IntentKind { return ActionERC20Approve.Kind() }
func (p ERC20ApproveParams) Form() chain.Form        { return paymentForm(p.Payment) }

// DelegationParams requests EIP-7702 revocation. A sponsor's envelope pays gas;
// the authorization always names the zero address, so neither payment nor a
// delegate address is supplied here.
type DelegationParams struct {
	AccountNonce uint64
}

// Family reports the family these params belong to.
func (DelegationParams) Family() protocol.Family { return protocol.FamilyEVM }

// Kind reports what the intent asks for: Action.Delegation.Kind().
func (DelegationParams) Kind() protocol.IntentKind { return ActionDelegation.Kind() }

// Form reports chain.FormIngredient unconditionally: a revocation never
// becomes a broadcast-ready transaction of its own -- Assemble hands back
// the canonical ingredient bytes its signed authorization tuple encodes to
// (assembleDelegation), and a sponsor_delegation envelope is what
// eventually broadcasts them. Unlike TransferParams and its two siblings,
// this answer does not depend on a payment mode: DelegationParams carries
// no Payment field to switch on.
func (DelegationParams) Form() chain.Form { return chain.FormIngredient }

// SponsorEnvelopeParams requests a transaction carrying another account's signed
// action. Ingredient contains EncodeIngredient bytes; construction rejects empty
// input, while Prepare performs full validation. The sponsor pays gas directly,
// and the envelope's native value is fixed at zero.
type SponsorEnvelopeParams struct {
	To         string // "0x" + 40 hex, the sponsored account -- never the sponsor's own address
	Ingredient []byte
	Payment    SelfPayment
}

func (SponsorEnvelopeParams) Family() protocol.Family   { return protocol.FamilyEVM }
func (SponsorEnvelopeParams) Kind() protocol.IntentKind { return ActionSponsorEnvelope.Kind() }

// Form reports chain.FormTransaction unconditionally: unlike the three
// payment-bearing actions above, a sponsor's envelope always produces a
// broadcast-ready transaction of its own -- that is the whole point of an
// envelope -- never an ingredient for a further envelope to consume.
func (SponsorEnvelopeParams) Form() chain.Form { return chain.FormTransaction }

// SponsorDelegationParams requests a revocation envelope. Its ingredient carries
// an authorization without an action signature, and the sponsor pays gas directly.
type SponsorDelegationParams struct {
	To         string // "0x" + 40 hex, the revoking account -- never the sponsor's own address
	Ingredient []byte
	Payment    SelfPayment
}

func (SponsorDelegationParams) Family() protocol.Family   { return protocol.FamilyEVM }
func (SponsorDelegationParams) Kind() protocol.IntentKind { return ActionSponsorDelegation.Kind() }
func (SponsorDelegationParams) Form() chain.Form          { return chain.FormTransaction }

// paymentForm distinguishes a sponsored ingredient from a self-paid transaction.
func paymentForm(p Payment) chain.Form {
	if p.Sponsored != nil {
		return chain.FormIngredient
	}

	return chain.FormTransaction
}

// NewIntent builds the intent p describes for the network chainGID names.
// Rejection precedence is family, supported kind, then concrete params type.
// A foreign concrete type remains ErrParamsForeign even when it claims a valid
// family and kind; Go interfaces cannot seal implementations across packages.
//
// A params value carrying no value at all -- a nil chain.Params, or a
// typed nil pointer to a params type, which is NOT a nil interface -- is
// refused here too, by chain.NilParams rather than by a bare `p == nil`:
// the accessors below have value receivers, so a `(*TransferParams)(nil)`
// that got past the guard would panic on the very next line instead of
// earning the ErrParamsForeign every other value this family does not own
// earns.
func NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	if chain.NilParams(p) || p.Family() != protocol.FamilyEVM {
		return chain.Intent{}, fmt.Errorf("%w: this family builds intents only from its own params types, got %T",
			chain.ErrParamsForeign, p)
	}

	if !slices.Contains((Family{}).Actions(), p.Kind()) {
		return chain.Intent{}, fmt.Errorf("%w: %q is not a kind this family declares in Actions()",
			chain.ErrKindUnsupported, p.Kind())
	}

	t, err := txIntentFromParams(p)
	if err != nil {
		return chain.Intent{}, err
	}

	err = checkParamsShape(t)
	if err != nil {
		return chain.Intent{}, err
	}

	networks, ok := (Family{}).Networks(protocol.AddressFormatEVM)
	if !ok || !networks.Contains(chainGID) {
		return chain.Intent{}, fmt.Errorf("%w: %q is not a chain id an EVM account may be used on",
			chain.ErrChainGIDUnsupported, chainGID)
	}

	chainID, err := chainIDOf(chainGID)
	if err != nil {
		return chain.Intent{}, err
	}

	t.ChainID = chainID

	payload, err := EncodeIntent(t)
	if err != nil {
		return chain.Intent{}, fmt.Errorf("encoding the intent payload: %w", err)
	}

	return chain.Intent{
		ChainGID: chainGID,
		Kind:     p.Kind(),
		Payload:  payload,
	}, nil
}

// checkParamsShape refuses, at construction, the params shapes whose
// payload this package's own DecodeIntent would then refuse -- so a caller
// building through NewIntent cannot mint an artifact a hub persists and
// only a ceremony discovers is unusable. The sentinel is
// chain.ErrIntentInvalid, not chain.ErrParamsForeign: the params belong to
// this family and carry the right kind, and the refusal is about a value,
// which is the same refusal DecodeIntent makes on the payload built from
// it. chain/bitcoin's own checkParamsShape states the same rule the same
// way.
//
// Reject numeric values outside the canonical int64 range and empty envelope
// ingredients. Full action and ingredient validation belongs to Prepare.
func checkParamsShape(t TxIntent) error {
	switch t.Action {
	case ActionDelegation:
		return checkAuthorizationNonce(t.AccountNonce)
	case ActionSponsorEnvelope, ActionSponsorDelegation:
		if len(t.Ingredient) == 0 {
			return fmt.Errorf("%w: ingredient must not be empty", chain.ErrIntentInvalid)
		}

		return checkSelfPayment(t.Payment.Self)
	case ActionTransfer, ActionERC20Transfer, ActionERC20Approve, ActionContractCall:
		if t.Payment.Sponsored == nil {
			return checkSelfPayment(t.Payment.Self)
		}

		err := checkCanonicalValue(t.Payment.Sponsored.DelegateNonce, "payment.delegate_nonce")
		if err != nil {
			return err
		}

		if t.Payment.Sponsored.Authorization == nil {
			return nil
		}

		return checkAuthorizationNonce(t.Payment.Sponsored.Authorization.AccountNonce)
	default:
		// Unreachable: txIntentFromParams dispatched on the same
		// kinds and refuses anything else before this switch is reached.
		return errActionNotImplemented(t.Action)
	}
}

// checkSelfPayment refuses a self payment's own nonce or gas limit when
// either does not fit the canonical int64 range (checkCanonicalValue). A nil
// self passes without comparing anything: it names no value this function
// could refuse, and a self-paid action carrying none at all is Prepare's
// own refusal (finishPaidTransaction), not a shape checkParamsShape exists
// to catch.
func checkSelfPayment(self *SelfPayment) error {
	if self == nil {
		return nil
	}

	err := checkCanonicalValue(self.Nonce, "payment.nonce")
	if err != nil {
		return err
	}

	return checkCanonicalValue(self.GasLimit, "payment.gas_limit")
}

// txIntentFromParams is NewIntent's type-assert door: it dispatches on
// p.Kind() -- already checked against Actions() by the caller -- to the one
// concrete params type that kind belongs to. Each case delegates to its own
// small builder (txIntentFromTransferParams and its five siblings) rather
// than filling TxIntent inline, which is what keeps this switch's own
// complexity below the package's cognitive-complexity limit -- the same
// reason decodeActionFields (intent.go) is split the same way.
func txIntentFromParams(p chain.Params) (TxIntent, error) {
	// ChainID is 0 in every builder below: NewIntent sets it once chainIDOf
	// accepts chainGID, right after this function returns.
	switch p.Kind() {
	case ActionContractCall.Kind():
		return txIntentFromContractCallParams(p)
	case ActionTransfer.Kind():
		return txIntentFromTransferParams(p)
	case ActionERC20Transfer.Kind():
		return txIntentFromERC20TransferParams(p)
	case ActionERC20Approve.Kind():
		return txIntentFromERC20ApproveParams(p)
	case ActionDelegation.Kind():
		return txIntentFromDelegationParams(p)
	case ActionSponsorEnvelope.Kind():
		return txIntentFromSponsorEnvelopeParams(p)
	case ActionSponsorDelegation.Kind():
		return txIntentFromSponsorDelegationParams(p)
	default:
		// Unreachable: Actions() above already filtered to the kinds this
		// switch handles, and every kind the enum names has a params type
		// here. Kept as a named refusal, not a panic, because a silent
		// admission gap would otherwise show up as a signature ceremony
		// spent on params this package never learned to encode.
		return TxIntent{}, fmt.Errorf("%w: kind %q is declared in Actions() but this switch does not implement it",
			chain.ErrKindUnsupported, p.Kind())
	}
}

func txIntentFromContractCallParams(p chain.Params) (TxIntent, error) {
	params, ok := p.(ContractCallParams)
	if !ok {
		return TxIntent{}, fmt.Errorf(
			"%w: contract_call requires ContractCallParams, got %T", chain.ErrParamsForeign, p)
	}
	err := chain.CheckIntentPayload(params.Data)
	if err != nil {
		return TxIntent{}, fmt.Errorf("constructing call intent: %w", err)
	}

	return TxIntent{
		ChainID: 0, Action: ActionContractCall, Payment: params.Payment,
		To: params.To, Value: params.Value, Data: params.Data,
		Token: "", Spender: "", Amount: "", AccountNonce: 0, Ingredient: nil,
	}, nil
}

func txIntentFromTransferParams(p chain.Params) (TxIntent, error) {
	params, ok := p.(TransferParams)
	if !ok {
		return TxIntent{}, fmt.Errorf("%w: kind %q must carry this package's own TransferParams, got %T",
			chain.ErrParamsForeign, p.Kind(), p)
	}

	return TxIntent{
		ChainID: 0,
		Action:  ActionTransfer, Payment: params.Payment,
		To: params.To, Value: params.Value,
		Token: "", Spender: "", Amount: "", AccountNonce: 0, Ingredient: nil,
		Data: nil,
	}, nil
}

func txIntentFromERC20TransferParams(p chain.Params) (TxIntent, error) {
	params, ok := p.(ERC20TransferParams)
	if !ok {
		return TxIntent{}, fmt.Errorf("%w: kind %q must carry this package's own ERC20TransferParams, got %T",
			chain.ErrParamsForeign, p.Kind(), p)
	}

	return TxIntent{
		ChainID: 0,
		Action:  ActionERC20Transfer, Payment: params.Payment,
		Token: params.Token, To: params.To, Amount: params.Amount,
		Value: "", Spender: "", AccountNonce: 0, Ingredient: nil,
		Data: nil,
	}, nil
}

func txIntentFromERC20ApproveParams(p chain.Params) (TxIntent, error) {
	params, ok := p.(ERC20ApproveParams)
	if !ok {
		return TxIntent{}, fmt.Errorf("%w: kind %q must carry this package's own ERC20ApproveParams, got %T",
			chain.ErrParamsForeign, p.Kind(), p)
	}

	return TxIntent{
		ChainID: 0,
		Action:  ActionERC20Approve, Payment: params.Payment,
		Token: params.Token, Spender: params.Spender, Amount: params.Amount,
		To: "", Value: "", AccountNonce: 0, Ingredient: nil,
		Data: nil,
	}, nil
}

// Revocation has no payment block; its sponsor's envelope pays gas.
func txIntentFromDelegationParams(p chain.Params) (TxIntent, error) {
	params, ok := p.(DelegationParams)
	if !ok {
		return TxIntent{}, fmt.Errorf("%w: kind %q must carry this package's own DelegationParams, got %T",
			chain.ErrParamsForeign, p.Kind(), p)
	}

	return TxIntent{
		ChainID: 0,
		Action:  ActionDelegation, Payment: Payment{Self: nil, Sponsored: nil},
		AccountNonce: params.AccountNonce,
		To:           "", Value: "", Token: "", Spender: "", Amount: "", Ingredient: nil,
		Data: nil,
	}, nil
}

func txIntentFromSponsorEnvelopeParams(p chain.Params) (TxIntent, error) {
	params, ok := p.(SponsorEnvelopeParams)
	if !ok {
		return TxIntent{}, fmt.Errorf("%w: kind %q must carry this package's own SponsorEnvelopeParams, got %T",
			chain.ErrParamsForeign, p.Kind(), p)
	}

	self := params.Payment

	return TxIntent{
		ChainID: 0,
		Action:  ActionSponsorEnvelope, Payment: Payment{Self: &self, Sponsored: nil},
		To: params.To, Ingredient: params.Ingredient,
		Value: "", Token: "", Spender: "", Amount: "", AccountNonce: 0,
		Data: nil,
	}, nil
}

func txIntentFromSponsorDelegationParams(p chain.Params) (TxIntent, error) {
	params, ok := p.(SponsorDelegationParams)
	if !ok {
		return TxIntent{}, fmt.Errorf("%w: kind %q must carry this package's own SponsorDelegationParams, got %T",
			chain.ErrParamsForeign, p.Kind(), p)
	}

	self := params.Payment

	return TxIntent{
		ChainID: 0,
		Action:  ActionSponsorDelegation, Payment: Payment{Self: &self, Sponsored: nil},
		To: params.To, Ingredient: params.Ingredient,
		Value: "", Token: "", Spender: "", Amount: "", AccountNonce: 0,
		Data: nil,
	}, nil
}

// chainIDOf extracts an admitted eip155 reference, requiring valid CAIP-2,
// canonical decimal spelling and a value within the family's int64 bound.
//
// The canonical spelling is its own check, not decoration: ParseUint reads
// "011155111" as 11155111, and an intent built from it would carry the right
// chain id under a non-canonical wrapper -- which Prepare's exact-string
// agreement check would then refuse at signing time, three calls too late.
// Refusing it here keeps NewIntent and Prepare agreeing on what an admitted
// chain id spells like.
func chainIDOf(chainGID string) (uint64, error) {
	parsed, err := caip.ParseChainID(chainGID)
	if err != nil {
		return 0, fmt.Errorf("%w: %q is not a well-formed CAIP-2 chain id: %w",
			chain.ErrChainGIDUnsupported, chainGID, err)
	}

	chainID, err := strconv.ParseUint(parsed.Reference, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %q does not carry a decimal EVM chain id",
			chain.ErrChainGIDUnsupported, chainGID)
	}

	if strconv.FormatUint(chainID, 10) != parsed.Reference {
		return 0, fmt.Errorf("%w: %q is not the canonical decimal spelling of %d",
			chain.ErrChainGIDUnsupported, chainGID, chainID)
	}

	if chainID > maxCanonicalValue {
		return 0, fmt.Errorf("%w: %q exceeds the canonical int64 range",
			chain.ErrChainGIDUnsupported, chainGID)
	}

	return chainID, nil
}
