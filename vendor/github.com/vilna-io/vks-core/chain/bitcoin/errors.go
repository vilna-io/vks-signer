// Package bitcoin implements the chain.Family seam for Bitcoin: SegWit
// address derivation, structured transfer params with NewIntent, intent
// validation and a manager's view, BIP-143 signing plans, and P2WPKH or
// P2SH-P2WPKH transaction assembly with script-engine verification.
package bitcoin

import "errors"

// ErrFeeInvalid means the amounts do not admit a relayable fee: the inputs
// do not cover amount plus change, the amounts overflow uint64, the fee
// works out to zero, or it buys less than the minimum relay rate for the
// size the transaction will have -- a transaction below the relay fee is
// carried by nobody and must never reach a signature ceremony.
var ErrFeeInvalid = errors.New("bitcoin: the fee implied by the intent's amounts is invalid")

// ErrDustOutput means an output's value is below its script's dust
// threshold: a dust output is refused by standardness rules on both
// mainnet and testnet, so a transaction carrying one would be assembled
// perfectly and then never confirm.
var ErrDustOutput = errors.New("bitcoin: an output is below the dust threshold")
