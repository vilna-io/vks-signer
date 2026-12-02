package evm

import (
	"fmt"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
)

// intentVersion is the only wire version accepted by DecodeIntent.
const intentVersion uint64 = 1

// paymentModeSelf and paymentModeSponsored are the two strings
// encodePayment/decodePayment tag Payment's own wire block with, and the
// two evmSelfPaymentView.Mode/evmSponsoredPaymentView.Mode (view.go) render
// on the JSON side -- one pair of constants for both, so the wire tag and
// the contract's own discriminator cannot drift apart.
const (
	paymentModeSelf      = "self"
	paymentModeSponsored = "sponsored"
)

// TxIntent is the structured transaction an EVM intent carries, tagged by
// Action so EncodeIntent and DecodeIntent know which of this action's own
// fields follow the payment block. It is the hub's payload byte-for-byte,
// and the signer rebuilds the transaction from it rather than trusting
// anyone's digest.
//
// Payment-bearing actions share one payment block; delegation omits it and
// sponsor envelopes carry self payment plus opaque signed ingredients.
type TxIntent struct {
	ChainID uint64
	Action  Action
	Payment Payment // absent on the wire for Action.Delegation; see EncodeIntent

	// To and Value carry Action.Transfer's recipient and amount.
	To    string // required "0x" + 40 hex destination; no contract creation
	Value string // decimal string, no scientific notation
	Data  []byte // opaque contract_call calldata, including empty bytes

	// Token, Spender and Amount carry Action.ERC20Transfer's and
	// Action.ERC20Approve's own fields. ERC20Transfer reuses To above for
	// its recipient -- the same idea as TransferParams.To, spelled once.
	Token   string // "0x" + 40 hex, the token contract
	Spender string // "0x" + 40 hex, ERC20Approve's spender
	Amount  string // decimal string, the token's own smallest unit

	// AccountNonce is the EVM nonce signed by a revocation authorization.
	// Its delegate is always zero and is not carried in the payload.
	AccountNonce uint64

	// Ingredient carries EncodeIngredient bytes for either envelope action.
	// To identifies the sponsored or revoking account, not the sponsor.
	Ingredient []byte
}

// EncodeIntent serializes t with the canonical package -- the same encoder
// every VKS security artifact hashes through, so the payload has a stable
// hash. It performs no business validation: an empty To or an unparseable
// Value are shapes Prepare rejects, on the decoded value, right before the
// transaction is built.
//
// Field order:
// version, chain id, action, then the payment block (mode, then the
// mode's own fields), then the action's own fields in the order its params
// struct declares them.
//
// Action.Delegation has no Payment field: a revocation pays no gas itself. The wire
// skips straight from action to the action's own field (account_nonce) --
// there is no mode tag, no "self" or "sponsored" string, nothing at all
// between them. DecodeIntent's mirror (decodeActionFields' delegation case,
// reached without ever calling decodePayment) is what makes a payload
// carrying a payment block after "delegation" fail: the decoder reads the
// payment mode string's own length-prefixed bytes as if they were
// account_nonce's fixed 8-byte field, and Uint64's own length check
// refuses it.
func EncodeIntent(t TxIntent) ([]byte, error) {
	enc := canonical.New().
		Uint64(intentVersion).
		Uint64(t.ChainID).
		String(string(t.Action))

	if t.Action != ActionDelegation {
		err := encodePayment(enc, t.Payment)
		if err != nil {
			return nil, err
		}
	}

	err := encodeActionFields(enc, t)
	if err != nil {
		return nil, err
	}

	payload := enc.Finish()
	err = chain.CheckIntentPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("encoding intent payload: %w", err)
	}

	return payload, nil
}

// errActionNotImplemented is what EncodeIntent's and DecodeIntent's action
// switches answer for an action string this wire shape carries no fields
// for: anything outside the enum -- which, from the wire's point of view,
// is "nothing here to read or write". A payload reaching the codec with
// such a string never came from NewIntent.
func errActionNotImplemented(action Action) error {
	return fmt.Errorf("%w: this package carries no wire fields for action %q", chain.ErrIntentInvalid, action)
}

// encodeActionFields writes t's own action fields, in the order its params
// struct declares them. A kind this wire shape does not carry is
// refused rather than silently encoded as an empty tail: EncodeIntent's
// caller would otherwise produce a payload no DecodeIntent could ever read
// back.
func encodeActionFields(enc *canonical.Encoder, t TxIntent) error {
	switch t.Action {
	case ActionContractCall:
		err := chain.CheckIntentPayload(t.Data)
		if err != nil {
			return fmt.Errorf("encoding call data: %w", err)
		}
		enc.String(t.To).String(t.Value).Bytes(t.Data)
	case ActionTransfer:
		enc.String(t.To).String(t.Value)
	case ActionERC20Transfer:
		enc.String(t.Token).String(t.To).String(t.Amount)
	case ActionERC20Approve:
		enc.String(t.Token).String(t.Spender).String(t.Amount)
	case ActionDelegation:
		enc.Uint64(t.AccountNonce)
	case ActionSponsorEnvelope, ActionSponsorDelegation:
		enc.String(t.To).Bytes(t.Ingredient)
	default:
		return errActionNotImplemented(t.Action)
	}

	return nil
}

// encodePayment writes p's payment block: the mode tag, then exactly that
// mode's own fields. p must carry exactly one of Self or Sponsored -- the
// same invariant Payment's own doc comment states -- and a payment naming
// neither or both is refused rather than silently encoded as one or the
// other.
func encodePayment(enc *canonical.Encoder, p Payment) error {
	switch {
	case p.Self != nil && p.Sponsored == nil:
		enc.String(paymentModeSelf).
			Uint64(p.Self.Nonce).
			Uint64(p.Self.GasLimit).
			String(p.Self.MaxFeePerGas).
			String(p.Self.MaxPriorityFeePerGas)
	case p.Sponsored != nil && p.Self == nil:
		enc.String(paymentModeSponsored).
			String(p.Sponsored.Sponsor).
			Uint64(p.Sponsored.DelegateNonce)

		if p.Sponsored.Authorization != nil {
			enc.Uint64(1).
				String(p.Sponsored.Authorization.Delegate).
				Uint64(p.Sponsored.Authorization.AccountNonce)
		} else {
			enc.Uint64(0)
		}
	default:
		return fmt.Errorf("%w: payment must carry exactly one of self or sponsored", chain.ErrIntentInvalid)
	}

	return nil
}

// decodeChainID reads chain_id and enforces the family's int64 policy bound.
func decodeChainID(dec *canonical.Decoder) (uint64, error) {
	chainID, err := dec.Uint64()
	if err != nil {
		return 0, fmt.Errorf("%w: reading chain_id: %w", chain.ErrIntentInvalid, err)
	}

	err = checkCanonicalValue(chainID, "chain_id")
	if err != nil {
		return 0, err
	}

	return chainID, nil
}

// DecodeIntent reverses EncodeIntent. It rejects unsupported versions or actions,
// malformed fields, unread fields and trailing bytes. Delegation has no payment
// block: its next field must be the fixed-width account nonce.
func DecodeIntent(payload []byte) (TxIntent, error) {
	err := chain.CheckIntentPayload(payload)
	if err != nil {
		return TxIntent{}, fmt.Errorf("decoding intent payload: %w", err)
	}
	dec, err := canonical.NewDecoder(payload)
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: decoding TxIntent: %w", chain.ErrIntentInvalid, err)
	}

	err = decodeIntentVersion(dec)
	if err != nil {
		return TxIntent{}, err
	}

	var t TxIntent

	t.ChainID, err = decodeChainID(dec)
	if err != nil {
		return TxIntent{}, err
	}

	action, err := dec.String()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading action: %w", chain.ErrIntentInvalid, err)
	}

	t.Action = Action(action)

	if t.Action != ActionDelegation {
		t.Payment, err = decodePayment(dec)
		if err != nil {
			return TxIntent{}, err
		}
	}

	err = decodeActionFields(dec, &t)
	if err != nil {
		return TxIntent{}, err
	}

	err = dec.Finish()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: finishing TxIntent decode: %w", chain.ErrIntentInvalid, err)
	}

	return t, nil
}

func decodeIntentVersion(dec *canonical.Decoder) error {
	version, err := dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading TxIntent version: %w", chain.ErrIntentInvalid, err)
	}
	if version != intentVersion {
		return fmt.Errorf("%w: unsupported TxIntent version %d, want %d",
			chain.ErrIntentInvalid, version, intentVersion)
	}

	return nil
}

// decodeActionFields reads t.Action's own fields, the mirror of
// encodeActionFields. An action this wire shape does not carry fields for
// -- including the garbage string the former wire shape's raw Nonce bytes
// decode to as a "string" here -- is refused rather than left partially
// read: nothing
// downstream of DecodeIntent may see a TxIntent this package cannot itself
// account for every byte of. Each case delegates to its own small reader
// (decodeTransferFields and its two siblings) rather than reading fields
// inline, which is what keeps this switch's own complexity below the
// package's cognitive-complexity limit.
func decodeActionFields(dec *canonical.Decoder, t *TxIntent) error {
	switch t.Action {
	case ActionContractCall:
		err := decodeTransferFields(dec, t)
		if err != nil {
			return err
		}
		data, err := dec.Bytes()
		if err != nil {
			return fmt.Errorf("%w: reading data: %w", chain.ErrIntentInvalid, err)
		}
		t.Data = append([]byte{}, data...)

		return nil
	case ActionTransfer:
		return decodeTransferFields(dec, t)
	case ActionERC20Transfer:
		return decodeERC20TransferFields(dec, t)
	case ActionERC20Approve:
		return decodeERC20ApproveFields(dec, t)
	case ActionDelegation:
		return decodeDelegationFields(dec, t)
	case ActionSponsorEnvelope, ActionSponsorDelegation:
		return decodeEnvelopeFields(dec, t)
	default:
		return errActionNotImplemented(t.Action)
	}
}

func decodeTransferFields(dec *canonical.Decoder, t *TxIntent) error {
	var err error

	t.To, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading to: %w", chain.ErrIntentInvalid, err)
	}

	t.Value, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading value: %w", chain.ErrIntentInvalid, err)
	}

	return nil
}

func decodeERC20TransferFields(dec *canonical.Decoder, t *TxIntent) error {
	var err error

	t.Token, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading token: %w", chain.ErrIntentInvalid, err)
	}

	t.To, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading to: %w", chain.ErrIntentInvalid, err)
	}

	t.Amount, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading amount: %w", chain.ErrIntentInvalid, err)
	}

	return nil
}

func decodeERC20ApproveFields(dec *canonical.Decoder, t *TxIntent) error {
	var err error

	t.Token, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading token: %w", chain.ErrIntentInvalid, err)
	}

	t.Spender, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading spender: %w", chain.ErrIntentInvalid, err)
	}

	t.Amount, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading amount: %w", chain.ErrIntentInvalid, err)
	}

	return nil
}

// decodeDelegationFields reads Action.Delegation's one field: no payment
// block precedes it (DecodeIntent's own guard), and no delegate address
// follows it -- a revocation's tuple always names the zero address, never
// one the wire carries (authorization.go's zeroAddress). The field is the
// nonce the revocation's tuple will be signed for, so the tuple's own
// validity bound applies to it here (checkAuthorizationNonce).
func decodeDelegationFields(dec *canonical.Decoder, t *TxIntent) error {
	var err error

	t.AccountNonce, err = dec.Uint64()
	if err != nil {
		return fmt.Errorf("%w: reading account_nonce: %w", chain.ErrIntentInvalid, err)
	}

	return checkAuthorizationNonce(t.AccountNonce)
}

// decodeEnvelopeFields reads the sponsored or revoking account and the canonical
// ingredient. Empty ingredients are rejected here; Prepare validates their contents.
func decodeEnvelopeFields(dec *canonical.Decoder, t *TxIntent) error {
	var err error

	t.To, err = dec.String()
	if err != nil {
		return fmt.Errorf("%w: reading to: %w", chain.ErrIntentInvalid, err)
	}

	t.Ingredient, err = dec.Bytes()
	if err != nil {
		return fmt.Errorf("%w: reading ingredient: %w", chain.ErrIntentInvalid, err)
	}

	if len(t.Ingredient) == 0 {
		return fmt.Errorf("%w: ingredient must not be empty", chain.ErrIntentInvalid)
	}

	return nil
}

// decodePayment reads the payment block EncodeIntent's encodePayment
// writes: the mode tag, then exactly that mode's own fields. A mode other
// than "self" or "sponsored" is refused -- it is not one of the two shapes
// this package's wire format ever writes.
func decodePayment(dec *canonical.Decoder) (Payment, error) {
	mode, err := dec.String()
	if err != nil {
		return Payment{}, fmt.Errorf("%w: reading payment mode: %w", chain.ErrIntentInvalid, err)
	}

	switch mode {
	case paymentModeSelf:
		return decodeSelfPayment(dec)
	case paymentModeSponsored:
		return decodeSponsoredPayment(dec)
	default:
		return Payment{}, fmt.Errorf("%w: unsupported payment mode %q", chain.ErrIntentInvalid, mode)
	}
}

func decodeSelfPayment(dec *canonical.Decoder) (Payment, error) {
	var (
		self SelfPayment
		err  error
	)

	self.Nonce, err = dec.Uint64()
	if err != nil {
		return Payment{}, fmt.Errorf("%w: reading payment.nonce: %w", chain.ErrIntentInvalid, err)
	}

	err = checkCanonicalValue(self.Nonce, "payment.nonce")
	if err != nil {
		return Payment{}, err
	}

	self.GasLimit, err = dec.Uint64()
	if err != nil {
		return Payment{}, fmt.Errorf("%w: reading payment.gas_limit: %w", chain.ErrIntentInvalid, err)
	}

	err = checkCanonicalValue(self.GasLimit, "payment.gas_limit")
	if err != nil {
		return Payment{}, err
	}

	self.MaxFeePerGas, err = dec.String()
	if err != nil {
		return Payment{}, fmt.Errorf("%w: reading payment.max_fee_per_gas: %w", chain.ErrIntentInvalid, err)
	}

	self.MaxPriorityFeePerGas, err = dec.String()
	if err != nil {
		return Payment{}, fmt.Errorf("%w: reading payment.max_priority_fee_per_gas: %w", chain.ErrIntentInvalid, err)
	}

	return Payment{Self: &self, Sponsored: nil}, nil
}

// decodeSponsoredDelegateNonce reads the nonce and enforces its int64 bound.
func decodeSponsoredDelegateNonce(dec *canonical.Decoder) (uint64, error) {
	delegateNonce, err := dec.Uint64()
	if err != nil {
		return 0, fmt.Errorf("%w: reading payment.delegate_nonce: %w", chain.ErrIntentInvalid, err)
	}

	err = checkCanonicalValue(delegateNonce, "payment.delegate_nonce")
	if err != nil {
		return 0, err
	}

	return delegateNonce, nil
}

func decodeSponsoredPayment(dec *canonical.Decoder) (Payment, error) {
	var (
		sponsored SponsoredPayment
		err       error
	)

	sponsored.Sponsor, err = dec.String()
	if err != nil {
		return Payment{}, fmt.Errorf("%w: reading payment.sponsor: %w", chain.ErrIntentInvalid, err)
	}

	sponsored.DelegateNonce, err = decodeSponsoredDelegateNonce(dec)
	if err != nil {
		return Payment{}, err
	}

	hasAuthorization, err := dec.Uint64()
	if err != nil {
		return Payment{}, fmt.Errorf("%w: reading payment.has_authorization: %w", chain.ErrIntentInvalid, err)
	}

	switch hasAuthorization {
	case 0:
		return Payment{Self: nil, Sponsored: &sponsored}, nil
	case 1:
		var authorization Authorization

		authorization.Delegate, err = dec.String()
		if err != nil {
			return Payment{}, fmt.Errorf("%w: reading payment.authorization.delegate: %w", chain.ErrIntentInvalid, err)
		}

		authorization.AccountNonce, err = dec.Uint64()
		if err != nil {
			return Payment{}, fmt.Errorf("%w: reading payment.authorization.account_nonce: %w",
				chain.ErrIntentInvalid, err)
		}

		err = checkAuthorizationNonce(authorization.AccountNonce)
		if err != nil {
			return Payment{}, err
		}

		sponsored.Authorization = &authorization

		return Payment{Self: nil, Sponsored: &sponsored}, nil
	default:
		return Payment{}, fmt.Errorf("%w: payment.has_authorization must be 0 or 1, got %d",
			chain.ErrIntentInvalid, hasAuthorization)
	}
}
