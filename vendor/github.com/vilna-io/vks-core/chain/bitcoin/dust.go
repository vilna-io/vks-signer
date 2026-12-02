package bitcoin

import (
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
)

// The dust formula's size terms, named after what they count rather than
// left as bare literals: the serialized satoshi amount is 8 bytes; an
// input spends 41 bytes before its script (prev txid, vout, input script
// length, sequence); and Core's "signature and pubkey push overhead" is
// 107 bytes -- 107/4 for a witness program, the discount being the whole
// point of SegWit.
const (
	txOutAmountLen      = 8
	txInFixedLen        = 41
	legacySpendOverhead = 107
	// witnessSpendOverhead is the witness discount applied to the legacy
	// overhead: 107 weight units become 107/4 bytes of spend size.
	witnessSpendOverhead = legacySpendOverhead / 4
)

// dustRelayFeeSatPerKvB is the relay-fee assumption the dust rule is cut
// at: 1000 sat/kvB, the default of Bitcoin Core and btcd alike, which makes
// the threshold formula 3 sat/vB of spend cost. A policy change upstream is
// a bump this package re-pins against mempool.IsDust, not a constant to
// edit silently.
const dustRelayFeeSatPerKvB = 3000

// dustRelayFeeSatPerVB is the same fee in sat/vB: the multiplier the
// threshold formula applies to an output's spend size.
const dustRelayFeeSatPerVB = dustRelayFeeSatPerKvB / 1000

// DustThreshold returns the smallest value in satoshi an output with this
// scriptPubKey can carry without being dust: three times what it would
// cost to spend such an output at the default relay fee. A value at the
// threshold is not dust; one satoshi below is.
//
// The formula is Bitcoin Core's and btcd's, stated once here:
//
//	spendSize = 8 + varintLen(len(script)) + len(script)   // the output
//	          + 41                                          // outpoint, script len, sequence
//	          + (107/4 if script is a witness program, else 107)
//	threshold = 3 * spendSize
//
// which gives the familiar 294 for P2WPKH, 540 for P2SH-P2WPKH, 546 for
// P2PKH and 330 for P2TR and P2WSH. The witness discount is the whole
// difference between the last two pairs: spending a witness program costs
// 107/4 bytes, spending anything else costs 107.
func DustThreshold(script []byte) uint64 {
	// wire.TxOut.SerializeSize is exactly the output's own bytes; spelled
	// out so the formula and the comment stay the same text.
	outputSize := len(script) + txOutAmountLen + wire.VarIntSerializeSize(uint64(len(script)))

	spendSize := outputSize + txInFixedLen
	if txscript.IsWitnessProgram(script) {
		spendSize += witnessSpendOverhead
	} else {
		spendSize += legacySpendOverhead
	}

	// 3 sat/vB times the spend size, exactly btcd's GetDustThreshold at its
	// default fee.
	return uint64(dustRelayFeeSatPerVB) * uint64(spendSize)
}
