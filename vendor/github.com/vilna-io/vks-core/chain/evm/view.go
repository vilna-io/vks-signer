package evm

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// Built transactions use type 2 without an authorization, or EIP-7702 type 4
// with one. Ingredient-producing actions have no built transaction.
const (
	builtTxType   = 2
	setCodeTxType = 4
)

// evmTransactionView renders View.Body with "family" at the top level and
// "kind" under "action". Full-width integers use decimal strings to preserve
// values beyond JavaScript's exact integer range; bounded y_parity stays numeric.
type evmTransactionView struct {
	Family string        `json:"family"`
	Action evmActionView `json:"action"`
}

// evmActionView contains the action kind, chain, payment and action details.
// Built holds the constructed transaction, or null when producing an ingredient.
type evmActionView struct {
	Kind    string `json:"kind"`
	ChainID string `json:"chain_id"`
	Payment any    `json:"payment"`
	Event   any    `json:"event"`
	Built   any    `json:"built"`
}

// evmSelfPaymentView renders fee amounts as decimal integer strings in wei.
type evmSelfPaymentView struct {
	Mode                 string `json:"mode"`
	Nonce                string `json:"nonce"`
	GasLimit             string `json:"gas_limit"`
	MaxFeePerGas         string `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string `json:"max_priority_fee_per_gas"`
}

// evmAuthorizationHintView describes an unsigned delegation installation.
type evmAuthorizationHintView struct {
	Delegate     string `json:"delegate"`
	AccountNonce string `json:"account_nonce"`
}

// evmSponsoredPaymentView describes the sponsor and delegation nonce.
// Authorization is always present: either an installation hint or null.
type evmSponsoredPaymentView struct {
	Mode          string                    `json:"mode"`
	Sponsor       string                    `json:"sponsor"`
	DelegateNonce string                    `json:"delegate_nonce"`
	Authorization *evmAuthorizationHintView `json:"authorization"`
}

// evmTransferEventView is Action.Transfer's own event fields.
type evmTransferEventView struct {
	To    string `json:"to"`
	Value string `json:"value"`
}

// evmERC20TransferEventView is Action.ERC20Transfer's own event fields.
type evmERC20TransferEventView struct {
	Token  string `json:"token"`
	To     string `json:"to"`
	Amount string `json:"amount"`
}

// evmERC20ApproveEventView is Action.ERC20Approve's own event fields.
type evmERC20ApproveEventView struct {
	Token   string `json:"token"`
	Spender string `json:"spender"`
	Amount  string `json:"amount"`
}

type evmContractCallEventView struct {
	To    string `json:"to"`
	Value string `json:"value"`
	Data  string `json:"data"`
}

// evmDelegationEventView carries only the revocation nonce. The delegate is
// fixed at zero and is not a payload field.
type evmDelegationEventView struct {
	AccountNonce string `json:"account_nonce"`
}

// evmSponsorEnvelopeEventView describes the account whose execution is funded,
// not the business meaning of its opaque signed call.
type evmSponsorEnvelopeEventView struct {
	To            string                     `json:"to"`
	Authorization *evmAuthorizationTupleView `json:"authorization"`
}

// evmSponsorDelegationEventView names the revoking account and its mandatory
// authorization tuple. A revocation envelope cannot omit that tuple.
type evmSponsorDelegationEventView struct {
	To            string                    `json:"to"`
	Authorization evmAuthorizationTupleView `json:"authorization"`
}

// evmAuthorizationTupleView renders a signed authorization in transaction lists
// and envelope events. Unsigned installation hints use evmAuthorizationHintView.
type evmAuthorizationTupleView struct {
	ChainID  string `json:"chain_id"`
	Delegate string `json:"delegate"`
	Nonce    string `json:"nonce"`
	YParity  uint8  `json:"y_parity"`
	R        string `json:"r"`
	S        string `json:"s"`
}

// evmBuiltTxView renders an assembled transaction for review. AuthorizationList
// is an empty array, not null, for type 2 and contains the tuple for type 4.
// Ingredient-producing actions do not render a built transaction.
type evmBuiltTxView struct {
	Type                 int                         `json:"type"`
	To                   string                      `json:"to"`
	Value                string                      `json:"value"`
	Calldata             string                      `json:"calldata"`
	Nonce                string                      `json:"nonce"`
	GasLimit             string                      `json:"gas_limit"`
	MaxFeePerGas         string                      `json:"max_fee_per_gas"`
	MaxPriorityFeePerGas string                      `json:"max_priority_fee_per_gas"`
	AuthorizationList    []evmAuthorizationTupleView `json:"authorization_list"`
}

// View uses the same preparation path as Prepare, preserving digest order and
// validation behavior, and renders the resulting intent as a JSON review body.
func View(acc chain.Account, i chain.Intent) (chain.View, error) {
	p, err := prepareIntent(acc, i)
	if err != nil {
		return chain.View{}, err
	}

	action, err := actionView(p)
	if err != nil {
		return chain.View{}, err
	}

	body, err := json.Marshal(evmTransactionView{
		Family: string(protocol.FamilyEVM),
		Action: action,
	})
	if err != nil {
		return chain.View{}, fmt.Errorf("encoding the evm transaction view: %w", err)
	}

	digests := make([][]byte, len(p.plan.Requests))
	for idx, request := range p.plan.Requests {
		digests[idx] = request.Message
	}

	return chain.View{
		Kind: i.Kind,
		// Form follows the action and, for the other three, the payment mode:
		// Action.Delegation answers chain.FormIngredient unconditionally
		// (DelegationParams.Form, params.go) because it never becomes a
		// broadcast-ready transaction of its own. Transfer, ERC20Transfer and
		// ERC20Approve answer chain.FormIngredient too when Payment.Sponsored
		// is set -- prepareIntent above routes a sponsored payment to
		// prepareSponsoredPlan, which succeeds and builds no transaction at
		// all (testdata/vectors/view_sponsored.json is exactly this case) --
		// and chain.FormTransaction otherwise, for an ordinary self-paid
		// EIP-1559 transaction. actionView's own p.tx != nil guard below is
		// what keeps that sponsored case honest: it is real code, not dead,
		// because it is what stops a nil transaction from ever reaching
		// builtView.
		Form:    formView(p.intent),
		Digests: digests,
		Body:    body,
	}, nil
}

// formView reports the chain.Form View's own Form field carries for t --
// the same answer t's params type gave Form() before NewIntent ever ran
// (chain.Params' own promise), read back off the action rather than
// re-derived from a second, independent rule that could drift from it.
// Action.Delegation answers FormIngredient unconditionally (it carries no
// Payment at all to switch on); the three payment-bearing actions answer it
// exactly when Payment.Sponsored is set.
func formView(t TxIntent) chain.Form {
	if t.Action == ActionDelegation || t.Payment.Sponsored != nil {
		return chain.FormIngredient
	}

	return chain.FormTransaction
}

// actionView renders the intent, decoded ingredient and transaction from the
// same preparation pass that produced the signing plan.
//
// Every Action is explicit here, with payment-bearing actions sharing built.
func actionView(p prepared) (evmActionView, error) {
	t := p.intent

	switch t.Action {
	case ActionDelegation:
		return evmActionView{
			Kind:    string(t.Action),
			ChainID: strconv.FormatUint(t.ChainID, 10),
			Payment: nil,
			Event:   evmDelegationEventView{AccountNonce: strconv.FormatUint(t.AccountNonce, 10)},
			Built:   nil,
		}, nil
	case ActionSponsorEnvelope, ActionSponsorDelegation:
		return envelopeActionView(p)
	case ActionTransfer, ActionERC20Transfer, ActionERC20Approve, ActionContractCall:
		return paidActionView(p)
	default:
		return evmActionView{}, fmt.Errorf(
			"%w: this package views no action %q",
			chain.ErrKindUnsupported,
			t.Action,
		)
	}
}

// paidActionView shares one calldata rendering between the technical event
// and the built transaction, without building either a second time.
func paidActionView(p prepared) (evmActionView, error) {
	t := p.intent
	payment, err := paymentView(t.Payment)
	if err != nil {
		return evmActionView{}, err
	}

	var built any
	calldata := ""
	if p.tx != nil {
		var transaction evmBuiltTxView
		transaction, err = builtView(p.tx, nil)
		if err != nil {
			return evmActionView{}, err
		}
		built = transaction
		calldata = transaction.Calldata
	}
	if t.Action == ActionContractCall && p.tx == nil {
		calldata = "0x" + hex.EncodeToString(t.Data)
	}
	event, err := eventView(t, calldata)
	if err != nil {
		return evmActionView{}, err
	}

	return evmActionView{
		Kind: string(t.Action), ChainID: strconv.FormatUint(t.ChainID, 10),
		Payment: payment, Event: event, Built: built,
	}, nil
}

// envelopeActionView renders the sponsor's own gas-bearing transaction.
func envelopeActionView(p prepared) (evmActionView, error) {
	t := p.intent

	payment, err := paymentView(t.Payment)
	if err != nil {
		return evmActionView{}, err
	}

	event := envelopeEventView(t, p.ingredient)

	built, err := builtView(p.tx, p.ingredient.Authorization)
	if err != nil {
		return evmActionView{}, err
	}

	return evmActionView{
		Kind:    string(t.Action),
		ChainID: strconv.FormatUint(t.ChainID, 10),
		Payment: payment,
		Event:   event,
		Built:   built,
	}, nil
}

// paymentView renders t.Payment: EVMSelfPayment for a self payment,
// EVMSponsoredPayment for a sponsored one -- Authorization present only
// when the payload's own installation hint is, matching the contract's
// required+nullable field exactly.
func paymentView(p Payment) (any, error) {
	switch {
	case p.Self != nil:
		return evmSelfPaymentView{
			Mode:                 paymentModeSelf,
			Nonce:                strconv.FormatUint(p.Self.Nonce, 10),
			GasLimit:             strconv.FormatUint(p.Self.GasLimit, 10),
			MaxFeePerGas:         p.Self.MaxFeePerGas,
			MaxPriorityFeePerGas: p.Self.MaxPriorityFeePerGas,
		}, nil
	case p.Sponsored != nil:
		var hint *evmAuthorizationHintView

		if p.Sponsored.Authorization != nil {
			hint = &evmAuthorizationHintView{
				Delegate:     p.Sponsored.Authorization.Delegate,
				AccountNonce: strconv.FormatUint(p.Sponsored.Authorization.AccountNonce, 10),
			}
		}

		return evmSponsoredPaymentView{
			Mode:          paymentModeSponsored,
			Sponsor:       p.Sponsored.Sponsor,
			DelegateNonce: strconv.FormatUint(p.Sponsored.DelegateNonce, 10),
			Authorization: hint,
		}, nil
	default:
		return nil, fmt.Errorf("%w: payment carries neither self nor sponsored", chain.ErrIntentInvalid)
	}
}

// eventView renders t's own action fields -- the union eventView's return
// type is the same "no second discriminator" any evmActionView carries.
func eventView(t TxIntent, calldata string) (any, error) {
	switch t.Action {
	case ActionContractCall:
		to, err := normalizeAddress(t.To)
		if err != nil {
			return nil, fmt.Errorf("%w: call destination: %w", chain.ErrIntentInvalid, err)
		}

		return evmContractCallEventView{To: to, Value: t.Value, Data: calldata}, nil
	case ActionTransfer:
		return evmTransferEventView{To: t.To, Value: t.Value}, nil
	case ActionERC20Transfer:
		return evmERC20TransferEventView{Token: t.Token, To: t.To, Amount: t.Amount}, nil
	case ActionERC20Approve:
		return evmERC20ApproveEventView{Token: t.Token, Spender: t.Spender, Amount: t.Amount}, nil
	case ActionDelegation, ActionSponsorEnvelope, ActionSponsorDelegation:
		// Unreachable: actionView renders Action.Delegation's event itself,
		// and envelopeEventView renders the sponsor's own two envelope
		// events, before this function is ever called for either. Named
		// explicitly (falling through to the same refusal default gives)
		// rather than left for default alone to catch, so the
		// exhaustive-switch check stays a live promise about every Action
		// this package names.
		fallthrough
	default:
		return nil, fmt.Errorf("%w: this package views no action %q", chain.ErrKindUnsupported, t.Action)
	}
}

// builtView renders type-2 and type-4 transactions. Type 4 requires an
// authorization tuple. Empty calldata is rendered as "0x", not omitted.
func builtView(tx types.TxData, authorization *AuthorizationTuple) (evmBuiltTxView, error) {
	switch v := tx.(type) {
	case *types.DynamicFeeTx:
		return evmBuiltTxView{
			Type:                 builtTxType,
			To:                   v.To.Hex(),
			Value:                v.Value.String(),
			Calldata:             "0x" + hex.EncodeToString(v.Data),
			Nonce:                strconv.FormatUint(v.Nonce, 10),
			GasLimit:             strconv.FormatUint(v.Gas, 10),
			MaxFeePerGas:         v.GasFeeCap.String(),
			MaxPriorityFeePerGas: v.GasTipCap.String(),
			AuthorizationList:    []evmAuthorizationTupleView{},
		}, nil
	case *types.SetCodeTx:
		return evmBuiltTxView{
			Type:                 setCodeTxType,
			To:                   v.To.Hex(),
			Value:                v.Value.ToBig().String(),
			Calldata:             "0x" + hex.EncodeToString(v.Data),
			Nonce:                strconv.FormatUint(v.Nonce, 10),
			GasLimit:             strconv.FormatUint(v.Gas, 10),
			MaxFeePerGas:         v.GasFeeCap.ToBig().String(),
			MaxPriorityFeePerGas: v.GasTipCap.ToBig().String(),
			AuthorizationList:    []evmAuthorizationTupleView{authorizationTupleView(*authorization)},
		}, nil
	default:
		return evmBuiltTxView{}, fmt.Errorf("%w: this package renders no built view for transaction type %T",
			chain.ErrKindUnsupported, tx)
	}
}

// authorizationTupleView renders the signer contract's EVMAuthorizationTuple.
// Signature components have a "0x" prefix and exactly 64 hex digits.
func authorizationTupleView(tuple AuthorizationTuple) evmAuthorizationTupleView {
	return evmAuthorizationTupleView{
		ChainID:  strconv.FormatUint(tuple.ChainID, 10),
		Delegate: tuple.Delegate,
		Nonce:    strconv.FormatUint(tuple.Nonce, 10),
		YParity:  tuple.YParity,
		R:        "0x" + hex.EncodeToString(tuple.R[:]),
		S:        "0x" + hex.EncodeToString(tuple.S[:]),
	}
}

// envelopeEventView retains funding target and authorization facts only.
func envelopeEventView(t TxIntent, ingredient Ingredient) any {
	if t.Action == ActionSponsorEnvelope {
		var authView *evmAuthorizationTupleView
		if ingredient.Authorization != nil {
			v := authorizationTupleView(*ingredient.Authorization)
			authView = &v
		}

		return evmSponsorEnvelopeEventView{To: t.To, Authorization: authView}
	}

	return evmSponsorDelegationEventView{
		To:            t.To,
		Authorization: authorizationTupleView(*ingredient.Authorization),
	}
}
