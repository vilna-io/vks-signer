package tron

import (
	"fmt"
	"math/big"
	"slices"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

func encodeActionParams(p chain.Params) ([]byte, error) {
	if native, ok := p.(TransferParams); ok {
		return EncodeIntent(TxIntent(native))
	}
	payload, err := encodeActionFields(p)
	if err != nil {
		return nil, err
	}
	_, err = decodeActionParams(p.Kind(), payload)
	if err != nil {
		return nil, err
	}

	return payload, nil
}

func encodeActionFields(p chain.Params) ([]byte, error) {
	if native, ok := p.(TransferParams); ok {
		return EncodeIntent(TxIntent(native))
	}
	if call, ok := p.(ContractCallParams); ok {
		err := chain.CheckIntentPayload(call.Data)
		if err != nil {
			return nil, fmt.Errorf("encoding call data: %w", err)
		}
	}
	enc := canonical.New().Uint64(intentVersion).String(string(p.Kind()))
	ref, err := encodeTaggedActionFields(enc, p)
	if err != nil {
		return nil, err
	}
	payload := enc.Bytes(ref.RefBlockBytes).
		Bytes(ref.RefBlockHash).
		Int64(ref.TimestampUnixMs).
		Int64(ref.ExpirationUnixMs).
		Finish()
	err = chain.CheckIntentPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("encoding action payload: %w", err)
	}

	return payload, nil
}

func encodeTaggedActionFields(enc *canonical.Encoder, p chain.Params) (Reference, error) {
	var ref Reference
	switch value := p.(type) {
	case ContractCallParams:
		ref = value.Reference
		enc.String(value.To).Int64(value.Value).Bytes(value.Data).Int64(value.FeeLimit)
	case TRC20TransferParams:
		ref = value.Reference
		enc.String(value.Token).String(value.To).String(value.Amount).Int64(value.FeeLimit)
	case AccountCreateParams:
		ref = value.Reference
		enc.String(value.To)
	case StakeParams:
		ref = value.Reference
		enc.String(string(value.Resource)).Int64(value.Amount)
	case DelegateResourceParams:
		ref = value.Reference
		enc.String(value.To).String(string(value.Resource)).Int64(value.Amount)
	case UndelegateResourceParams:
		ref = value.Reference
		enc.String(value.To).String(string(value.Resource)).Int64(value.Amount)
	case UnstakeParams:
		ref = value.Reference
		enc.String(string(value.Resource)).Int64(value.Amount)
	case WithdrawUnstakedParams:
		ref = value.Reference
	default:
		return ref, fmt.Errorf(
			"%w: kind %q requires its own concrete params, got %T",
			chain.ErrParamsForeign, p.Kind(), p,
		)
	}

	return ref, nil
}

func decodeActionParams(kind protocol.IntentKind, payload []byte) (chain.Params, error) {
	err := chain.CheckIntentPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("decoding action payload: %w", err)
	}
	if kind == ActionTransfer.Kind() {
		t, decodeErr := DecodeIntent(payload)
		if decodeErr != nil {
			return nil, decodeErr
		}
		t.RefBlockBytes = slices.Clone(t.RefBlockBytes)
		t.RefBlockHash = slices.Clone(t.RefBlockHash)

		return TransferParams(t), nil
	}
	dec, err := canonical.NewDecoder(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: action decoder: %w", chain.ErrIntentInvalid, err)
	}
	version, err := dec.Uint64()
	if err != nil {
		return nil, fmt.Errorf("%w: action version: %w", chain.ErrIntentInvalid, err)
	}
	if version != intentVersion {
		return nil, fmt.Errorf("%w: unknown action version %d", chain.ErrIntentInvalid, version)
	}
	tag, err := dec.String()
	if err != nil {
		return nil, fmt.Errorf("%w: action tag: %w", chain.ErrIntentInvalid, err)
	}
	if tag != string(kind) {
		return nil, fmt.Errorf("%w: action tag %q disagrees with %q", chain.ErrIntentInvalid, tag, kind)
	}

	return decodeActionBody(kind, dec)
}

type actionReader struct {
	dec *canonical.Decoder
	err error
}

func (r *actionReader) text() string {
	if r.err != nil {
		return ""
	}
	var value string
	value, r.err = r.dec.String()

	return value
}

func (r *actionReader) positive() int64 {
	if r.err != nil {
		return 0
	}
	var value int64
	value, r.err = r.dec.Int64()
	if r.err == nil && value <= 0 {
		r.err = fmt.Errorf("%w: amount or fee must be positive", chain.ErrIntentInvalid)
	}

	return value
}

func (r *actionReader) resource() Resource {
	value := Resource(r.text())
	if r.err == nil && value != ResourceBandwidth && value != ResourceEnergy {
		r.err = fmt.Errorf("%w: unknown resource %q", chain.ErrIntentInvalid, value)
	}

	return value
}

func (r *actionReader) tokenAmount() string {
	value := r.text()
	if r.err == nil && !validTokenAmount(value) {
		r.err = fmt.Errorf("%w: noncanonical uint256", chain.ErrIntentInvalid)
	}

	return value
}

func (r *actionReader) reference() Reference {
	if r.err != nil {
		var empty Reference

		return empty
	}
	var value Reference
	value, r.err = decodeReference(r.dec)

	return value
}

func decodeActionBody(kind protocol.IntentKind, dec *canonical.Decoder) (chain.Params, error) {
	reader := actionReader{dec: dec, err: nil}
	params, err := reader.params(kind)
	if err != nil {
		return nil, err
	}
	if call, ok := params.(ContractCallParams); ok && reader.err == nil {
		_, reader.err = AddressBytes(call.To)
	}
	if reader.err != nil {
		return nil, fmt.Errorf("%w: reading action: %w", chain.ErrIntentInvalid, reader.err)
	}

	return params, nil
}

func (r *actionReader) params(kind protocol.IntentKind) (chain.Params, error) {
	var p chain.Params
	switch kind {
	case ActionContractCall.Kind():
		p = ContractCallParams{
			To: r.text(), Value: r.nativeValue(), Data: r.bytes(),
			FeeLimit: r.positive(), Reference: r.reference(),
		}
	case ActionTRC20Transfer.Kind():
		p = TRC20TransferParams{
			Token:     r.text(),
			To:        r.text(),
			Amount:    r.tokenAmount(),
			FeeLimit:  r.positive(),
			Reference: r.reference(),
		}
	case ActionAccountCreate.Kind():
		p = AccountCreateParams{To: r.text(), Reference: r.reference()}
	case ActionStake.Kind():
		p = StakeParams{Resource: r.resource(), Amount: r.positive(), Reference: r.reference()}
	case ActionDelegateResource.Kind():
		p = DelegateResourceParams{
			To:        r.text(),
			Resource:  r.resource(),
			Amount:    r.positive(),
			Reference: r.reference(),
		}
	case ActionUndelegateResource.Kind():
		p = UndelegateResourceParams{
			To:        r.text(),
			Resource:  r.resource(),
			Amount:    r.positive(),
			Reference: r.reference(),
		}
	case ActionUnstake.Kind():
		p = UnstakeParams{Resource: r.resource(), Amount: r.positive(), Reference: r.reference()}
	case ActionWithdrawUnstaked.Kind():
		p = WithdrawUnstakedParams{Reference: r.reference()}
	default:
		return nil, fmt.Errorf("%w: %q", chain.ErrKindUnsupported, kind)
	}

	return p, nil
}

func (r *actionReader) nativeValue() int64 {
	if r.err != nil {
		return 0
	}
	value, err := r.dec.Int64()
	r.err = err
	if err == nil && value < 0 {
		r.err = fmt.Errorf("%w: native value must be nonnegative", chain.ErrIntentInvalid)
	}

	return value
}

func (r *actionReader) bytes() []byte {
	if r.err != nil {
		return nil
	}
	value, err := r.dec.Bytes()
	r.err = err

	return append([]byte{}, value...)
}

func decodeReference(dec *canonical.Decoder) (Reference, error) {
	var t TxIntent
	err := decodeRefBlock(dec, &t)
	if err != nil {
		var empty Reference

		return empty, err
	}
	t.TimestampUnixMs, err = dec.Int64()
	if err != nil {
		var empty Reference

		return empty, fmt.Errorf("%w: reading timestamp: %w", chain.ErrIntentInvalid, err)
	}
	t.ExpirationUnixMs, err = dec.Int64()
	if err != nil {
		var empty Reference

		return empty, fmt.Errorf("%w: reading expiration: %w", chain.ErrIntentInvalid, err)
	}
	err = dec.Finish()
	if err != nil {
		var empty Reference

		return empty, fmt.Errorf("%w: finishing action: %w", chain.ErrIntentInvalid, err)
	}
	err = validateExpirationWindow(t)
	if err != nil {
		var empty Reference

		return empty, fmt.Errorf("%w: %w", chain.ErrIntentInvalid, err)
	}

	return Reference{
		slices.Clone(t.RefBlockBytes),
		slices.Clone(t.RefBlockHash),
		t.TimestampUnixMs,
		t.ExpirationUnixMs,
	}, nil
}

const decimalBase = 10

func validTokenAmount(s string) bool {
	if len(s) == 0 || len(s) > 78 || s[0] == '0' {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, ok := new(big.Int).SetString(s, decimalBase)

	return ok && n.BitLen() <= 256
}
