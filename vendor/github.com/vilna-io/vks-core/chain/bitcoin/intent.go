package bitcoin

import (
	"fmt"
	"math"

	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
)

// intentVersion is the only TxIntent wire version DecodeIntent accepts.
const intentVersion uint64 = 1

// maxVout is the largest outpoint index the wire format can carry: the
// field is four bytes on the wire, so the intent keeps it as uint32 and
// DecodeIntent refuses anything wider.
const maxVout = math.MaxUint32

// Input names one outpoint a transaction spends. ScriptPubKey is the
// scriptPubKey of the output being spent, as the hub's UTXO view carries
// it: the signer re-derives the BIP-143 scriptCode from it instead of
// trusting anyone's digest.
type Input struct {
	TxID         string // 64 hex characters, as the node displays it
	Vout         uint32
	Amount       uint64 // in satoshi
	ScriptPubKey []byte
	Sequence     uint32
}

// TxIntent is the structured transaction a Bitcoin intent carries. It is
// the hub's payload byte-for-byte, and the signer rebuilds the transaction
// from it rather than trusting anyone's digest.
//
// Change of zero means no change output at all -- the whole remainder
// is fee -- rather than a zero-value change output.
type TxIntent struct {
	Inputs []Input // at least one, all one kind, all this account's
	To     string  // recipient address in the chain id's network encoding
	Amount uint64  // in satoshi, > 0
	Change uint64  // in satoshi; 0 means no change output
}

// EncodeIntent serializes t with the canonical package -- the same encoder
// every VKS security artifact hashes through, so the payload has a stable
// hash. It performs no business validation: an empty input list or a zero
// amount are shapes View and Prepare reject, on the decoded value,
// right before the transaction is built. Encoding a struct that will later
// fail validation is not itself an error.
//
// Each input travels as its own canonical message, Nested inside the
// repeated field -- the layout AccountCertificate.EncodeFile uses for its
// acceptance list, so a list of inputs and a list of acceptances decode by
// the same rule.
func EncodeIntent(t TxIntent) ([]byte, error) {
	if len(t.To) > chain.MaxIntentPayloadBytes {
		return nil, fmt.Errorf("%w: oversized recipient", chain.ErrIntentInvalid)
	}
	for _, input := range t.Inputs {
		if len(input.ScriptPubKey) > chain.MaxIntentPayloadBytes || len(input.TxID) > chain.MaxIntentPayloadBytes {
			return nil, fmt.Errorf("%w: oversized input", chain.ErrIntentInvalid)
		}
	}
	payload := canonical.New().
		Uint64(intentVersion).
		Repeated(len(t.Inputs), func(i int, sub *canonical.Encoder) {
			sub.Nested(canonical.New().
				String(t.Inputs[i].TxID).
				Uint64(uint64(t.Inputs[i].Vout)).
				Uint64(t.Inputs[i].Amount).
				Bytes(t.Inputs[i].ScriptPubKey).
				Finish())
		}).
		String(t.To).
		Uint64(t.Amount).
		Uint64(t.Change).
		Finish()
	err := chain.CheckIntentPayload(payload)
	if err != nil {
		return nil, fmt.Errorf("checking transfer payload: %w", err)
	}

	return payload, nil
}

// DecodeIntent reverses EncodeIntent. It rejects a payload declaring any
// version other than intentVersion, and -- via Decoder.Finish -- a payload
// with an unread field or trailing bytes: shapes that mean the payload was
// not produced by EncodeIntent, or that this package's read order has
// drifted from its write order. An empty input list is accepted here as a
// decoding shape; rebuildIntent is where an intent that cannot be built is
// refused.
func DecodeIntent(payload []byte) (TxIntent, error) {
	err := chain.CheckIntentPayload(payload)
	if err != nil {
		return TxIntent{}, fmt.Errorf("checking transfer payload: %w", err)
	}
	dec, err := canonical.NewDecoder(payload)
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: decoding TxIntent: %w", chain.ErrIntentInvalid, err)
	}

	version, err := dec.Uint64()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading TxIntent version: %w", chain.ErrIntentInvalid, err)
	}

	if version != intentVersion {
		return TxIntent{}, fmt.Errorf("%w: unsupported TxIntent version %d, want %d",
			chain.ErrIntentInvalid, version, intentVersion)
	}

	var t TxIntent

	t.Inputs, err = decodeIntentInputs(dec)
	if err != nil {
		return TxIntent{}, err
	}

	t.To, err = dec.String()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading to: %w", chain.ErrIntentInvalid, err)
	}

	t.Amount, err = dec.Uint64()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading amount_sat: %w", chain.ErrIntentInvalid, err)
	}

	t.Change, err = dec.Uint64()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: reading change_sat: %w", chain.ErrIntentInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return TxIntent{}, fmt.Errorf("%w: finishing TxIntent decode: %w", chain.ErrIntentInvalid, err)
	}

	return t, nil
}

// decodeIntentInputs reads the repeated input list. Each element is its own
// canonical message -- the inverse of the Nested write in EncodeIntent.
func decodeIntentInputs(dec *canonical.Decoder) ([]Input, error) {
	elems, err := dec.Repeated()
	if err != nil {
		return nil, fmt.Errorf("%w: reading inputs: %w", chain.ErrIntentInvalid, err)
	}

	if len(elems) == 0 {
		return nil, nil
	}

	inputs := make([]Input, 0, len(elems))
	for i, elem := range elems {
		input, decErr := decodeIntentInput(elem)
		if decErr != nil {
			return nil, fmt.Errorf("input %d: %w", i, decErr)
		}

		inputs = append(inputs, input)
	}

	return inputs, nil
}

// decodeIntentInput reads one input's four fields and Finish'es the element,
// refusing an element with unread fields or trailing bytes.
func decodeIntentInput(elem []byte) (Input, error) {
	dec, err := canonical.NewDecoder(elem)
	if err != nil {
		return Input{}, fmt.Errorf("%w: decoding input: %w", chain.ErrIntentInvalid, err)
	}

	var input Input

	input.TxID, err = dec.String()
	if err != nil {
		return Input{}, fmt.Errorf("%w: reading input txid: %w", chain.ErrIntentInvalid, err)
	}

	vout, err := dec.Uint64()
	if err != nil {
		return Input{}, fmt.Errorf("%w: reading input vout: %w", chain.ErrIntentInvalid, err)
	}

	if vout > maxVout {
		return Input{}, fmt.Errorf("%w: input vout %d exceeds the 32-bit outpoint index",
			chain.ErrIntentInvalid, vout)
	}

	input.Vout = uint32(vout)

	input.Amount, err = dec.Uint64()
	if err != nil {
		return Input{}, fmt.Errorf("%w: reading input amount_sat: %w", chain.ErrIntentInvalid, err)
	}

	input.ScriptPubKey, err = dec.Bytes()
	if err != nil {
		return Input{}, fmt.Errorf("%w: reading input script_pub_key: %w", chain.ErrIntentInvalid, err)
	}

	err = dec.Finish()
	if err != nil {
		return Input{}, fmt.Errorf("%w: finishing input decode: %w", chain.ErrIntentInvalid, err)
	}

	return input, nil
}

// Fee returns the fee the intent's amounts imply: sum(inputs) minus amount
// minus change. It refuses when the inputs do not cover the outputs, when
// any sum overflows uint64, or when the fee works out to zero -- a
// zero-fee transaction is not relayed, so treating it as valid would hand
// the ceremony a transaction that can never confirm.
func Fee(t TxIntent) (uint64, error) {
	var sumIn uint64
	for _, in := range t.Inputs {
		next, ok := checkedAdd(sumIn, in.Amount)
		if !ok {
			return 0, fmt.Errorf("%w: input amounts overflow uint64", ErrFeeInvalid)
		}

		sumIn = next
	}

	out, ok := checkedAdd(t.Amount, t.Change)
	if !ok {
		return 0, fmt.Errorf("%w: amount plus change overflows uint64", ErrFeeInvalid)
	}

	if sumIn < out {
		return 0, fmt.Errorf("%w: inputs %d do not cover amount %d plus change %d",
			ErrFeeInvalid, sumIn, t.Amount, t.Change)
	}

	fee := sumIn - out
	if fee == 0 {
		return 0, fmt.Errorf("%w: zero fee", ErrFeeInvalid)
	}

	return fee, nil
}

// minRelayFeeSatPerVByte is the default minimum relay fee of Bitcoin Core
// and btcd, 1000 sat/kvB, in the unit the size estimate speaks. It is a
// different rule from the dust threshold's 3 sat/vB: that one prices
// spending an output, this one prices relaying a transaction.
const minRelayFeeSatPerVByte = 1

// validateFeeRate refuses a fee that buys less than the minimum relay rate
// for the size the transaction will have. Fee alone cannot: it sees the
// amounts, not the size, so it can only refuse a fee of zero. One satoshi
// on a 209-vB transfer passes that test, renders as "0.0 sat/vB" to the
// manager and is then relayed by nobody -- a ceremony spent on a
// transaction the network will not carry. A vsize of zero means the
// estimate has no opinion (no inputs, or a format this family does not
// serve), and neither has this check.
func validateFeeRate(fee uint64, vsize int) error {
	if vsize <= 0 {
		return nil
	}

	floor := uint64(vsize) * minRelayFeeSatPerVByte
	if fee < floor {
		return fmt.Errorf("%w: fee %d sat is below the %d sat/vB relay minimum, %d sat for %d vB",
			ErrFeeInvalid, fee, minRelayFeeSatPerVByte, floor, vsize)
	}

	return nil
}

// checkedAdd adds a and b, reporting overflow instead of wrapping: money
// arithmetic that wraps would turn an unaffordable intent into an
// affordable one.
func checkedAdd(a, b uint64) (uint64, bool) {
	sum := a + b
	if sum < a {
		return 0, false
	}

	return sum, true
}
