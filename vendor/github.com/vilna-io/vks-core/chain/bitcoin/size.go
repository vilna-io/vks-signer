package bitcoin

import (
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/vilna-io/vks-core/protocol"
)

// The weight arithmetic below is the standard one, stated in weight units
// (one vbyte = 4 weight units, witness data discounted by the same 4):
//
//   - base overhead: the 9 non-witness bytes every transaction this
//     package builds carries outside its input count (4 version, 4
//     locktime, the output-count varint, which is one byte for the one or
//     two outputs built here) at weight 4, plus marker and flag at weight
//     1 each -- 38;
//   - the input-count varint on top of that, counted per intent rather
//     than folded into the base: CompactSize spends one byte below 253
//     inputs, three from 253 and five from 65 536. Pinning it at one byte
//     would understate the size, and therefore overstate the fee rate, of
//     exactly the large consolidations where the estimate is worth having;
//   - a P2WPKH input: 41 non-witness bytes (outpoint, empty scriptSig,
//     sequence) at weight 4, plus a 108-byte witness (stack count, a
//     72-byte DER signature at its push, a 33-byte compressed key) --
//     272;
//   - a P2SH-P2WPKH input: the same plus the 23-byte redeem script pushed
//     into the scriptSig -- 364;
//   - an output: 8 (value) + 1 (script len) + len(script), at weight 4 --
//     124 for a 22-byte P2WPKH scriptPubKey, 128 for a 23-byte
//     P2SH-P2WPKH one.
const (
	txBaseWeight              = 38
	p2wpkhInputWeight         = 272
	p2shP2wpkhInputWeight     = 364
	outputWeightPerScriptByte = 4
	outputFixedWeight         = 9 * 4
)

// maxInputs bounds how many BIP-143 digests one intent may demand. Every
// input is a separate MPC signing ceremony with the quorum, so the input
// list of an untrusted payload is a bill the signers pay: without a bound,
// one intent orders as many rounds as it likes. Five hundred is far above
// any consolidation an account of this system can accumulate and far below
// a denial of service.
//
// The shared transaction builder additionally enforces maxStandardVSize,
// including arbitrary ordered output scripts.
const maxInputs = 500

// maxStandardVSize is the standardness ceiling on transaction size in
// vbytes: 400 000 weight units. A larger transaction is relayed by nobody,
// so a quorum signing it would spend its rounds on something that can
// never confirm.
const maxStandardVSize = 100000

// VirtualSize estimates the virtual size, in vbytes, of the transaction
// this intent builds when signed: overhead, the inputs at their kind's
// weight, and one output for the recipient plus one for change when there
// is change. The format selects the input kind the way Family.Networks
// does -- a P2WPKH format means P2WPKH inputs, a P2SH format means
// P2SH-P2WPKH inputs -- and any format this family does not serve yields 0:
// no estimate at all, not a small one. The estimate pins against the
// serialized transaction in the assembly task's tests.
func VirtualSize(t TxIntent, f protocol.AddressFormat) int {
	kind, ok := inputKindForFormat(f)
	if !ok {
		return 0
	}

	return vsizeOfIntent(t, kind)
}

// weightUnitsPerVByte is Bitcoin's fixed ratio between weight units and
// virtual bytes; vsize is the weight rounded UP to whole vbytes.
const weightUnitsPerVByte = 4

// vsizeOfIntent is VirtualSize with the input kind already resolved. (The
// name differs from VirtualSize beyond case alone: revive refuses two
// identifiers distinguished only by capitalization.)
func vsizeOfIntent(t TxIntent, kind inputKind) int {
	if len(t.Inputs) == 0 {
		return 0
	}

	inputWeight := p2wpkhInputWeight
	if kind == kindP2SHP2WPKH {
		inputWeight = p2shP2wpkhInputWeight
	}

	// The recipient's script length is a property of the address type, not
	// of the network it lives on; resolve it network-agnostically so the
	// estimate does not depend on which params an address string decodes
	// under. To is validated before anything signs, so an address that
	// decodes nowhere yields 0 here and 0 is what the manager sees.
	recipientLen, ok := scriptLengthOf(t.To)
	if !ok {
		return 0
	}

	weight := txBaseWeight +
		wire.VarIntSerializeSize(uint64(len(t.Inputs)))*weightUnitsPerVByte +
		len(t.Inputs)*inputWeight +
		recipientWeight(recipientLen)

	if t.Change > 0 {
		changeLen := 22
		if kind == kindP2SHP2WPKH {
			changeLen = 23
		}

		weight += recipientWeight(changeLen)
	}

	return (weight + weightUnitsPerVByte - 1) / weightUnitsPerVByte
}

// inputKindForFormat maps a served address format onto the input kind a
// transaction built for it spends.
func inputKindForFormat(format protocol.AddressFormat) (inputKind, bool) {
	p2wpkh := format == protocol.AddressFormatP2WPKH ||
		format == protocol.AddressFormatP2WPKHTestnet

	if p2wpkh {
		return kindP2WPKH, true
	}

	p2sh := format == protocol.AddressFormatP2SH ||
		format == protocol.AddressFormatP2SHTestnet

	if p2sh {
		return kindP2SHP2WPKH, true
	}

	return kindP2WPKH, false
}

// recipientWeight is the weight of one output carrying a script of the
// given length.
func recipientWeight(scriptLen int) int {
	return outputFixedWeight + scriptLen*outputWeightPerScriptByte
}

// scriptLengthOf resolves the scriptPubKey length an address encodes,
// trying either network: address type -- and therefore script shape -- is
// network-independent, and only the length matters here.
func scriptLengthOf(address string) (int, bool) {
	for _, net := range servedNetworks() {
		script, err := scriptForAddressOn(address, net)
		if err == nil {
			return len(script), true
		}
	}

	return 0, false
}
