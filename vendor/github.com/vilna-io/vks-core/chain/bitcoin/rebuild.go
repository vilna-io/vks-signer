package bitcoin

import (
	"bytes"
	"fmt"

	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/vilna-io/vks-core/chain"
)

// txIDLen is a transaction id's display length: 32 bytes of hash, hex.
const txIDLen = 64

// built is everything one valid intent determines: the decoded intent, the
// account's own scripts, which kind its inputs are, the network it runs
// on, the recipient's script, and the fee and size the amounts imply.
// Prepare, View and Assemble all rebuild the same struct, so all three see
// the same transaction.
type built struct {
	intent      TxIntent
	own         ownScripts
	kind        inputKind
	params      *chaincfg.Params
	networkName string
	fee         uint64
	vsize       int
	version     int32
	lockTime    uint32
	outputs     []Output
}

// rebuildIntent turns a chain.Intent into a built transaction: the account
// admission first -- the served-format gate and the account's own network
// split (see admitAccount) -- then the kind, then the payload's shape and
// the account, then completeBuild's network, recipient, amounts and dust
// rule, in that order. The order is the audit trail: each stage's error
// names the first thing that made the intent impossible, and admission
// comes first because a mainnet account handed a testnet intent is refused
// on whose account this is before anything about the intent is read.
func rebuildIntent(acc chain.Account, i chain.Intent) (built, error) {
	err := admitAccount(acc, i.ChainGID)
	if err != nil {
		return built{}, err
	}

	if i.Kind == ActionTransaction.Kind() {
		p, decodeErr := DecodeTransaction(i.Payload)
		if decodeErr != nil {
			return built{}, decodeErr
		}
		accountErr := validateAccount(acc)
		if accountErr != nil {
			return built{}, accountErr
		}

		return completeTransaction(p, acc, i.ChainGID)
	}
	if i.Kind != ActionTransfer.Kind() {
		return built{}, fmt.Errorf("%w: %q", chain.ErrKindUnsupported, i.Kind)
	}

	t, err := DecodeIntent(i.Payload)
	if err != nil {
		return built{}, err
	}

	err = validateAccount(acc)
	if err != nil {
		return built{}, err
	}

	return completeBuild(t, acc, i.ChainGID)
}

// completeBuild is rebuildIntent's second half: everything that needs the
// already-decoded intent. The served-format gate and the account's own
// scripts and inputs first, then the network, the recipient, the fee the
// amounts imply and the dust rule.
func completeBuild(t TxIntent, acc chain.Account, chainGID string) (built, error) {
	if t.Amount == 0 {
		return built{}, fmt.Errorf("%w: amount must be positive", chain.ErrIntentInvalid)
	}

	kind, err := servedInputKind(acc)
	if err != nil {
		return built{}, err
	}

	own, err := newOwnScripts(acc.PublicKey)
	if err != nil {
		return built{}, err
	}

	ownScript := own.scriptOf(kind)

	err = validateInputs(t, ownScript)
	if err != nil {
		return built{}, err
	}

	toScript, err := recipientScript(t, acc)
	if err != nil {
		return built{}, err
	}

	inputs := make([]Input, len(t.Inputs))
	copy(inputs, t.Inputs)
	for j := range inputs {
		inputs[j].Sequence = rbfSequence
	}
	outputs := []Output{{Amount: t.Amount, ScriptPubKey: toScript}}
	if t.Change > 0 {
		outputs = append(outputs, Output{Amount: t.Change, ScriptPubKey: ownScript})
	}
	b, err := completeTransaction(
		TransactionParams{Version: transactionVersion, LockTime: 0, Inputs: inputs, Outputs: outputs},
		acc,
		chainGID,
	)
	if err != nil {
		return built{}, err
	}
	b.intent.To, b.intent.Amount, b.intent.Change = t.To, t.Amount, t.Change

	return b, nil
}

// recipientScript resolves the account's own network from its address
// format, then the recipient's scriptPubKey that address decodes to on it.
// admitAccount already guarantees an account's format and its chain id agree
// on mainnet/testnet, so the network read from the format is the network
// this intent runs on. The two steps are combined so completeBuild sees one
// refusal path for the recipient, not two.
func recipientScript(t TxIntent, acc chain.Account) ([]byte, error) {
	net, ok := networkForFormat(acc.Format)
	if !ok {
		return nil, fmt.Errorf("%w: format %q carries no address encoding",
			chain.ErrUnsupportedAddressFormat, acc.Format)
	}

	return scriptForAddressOn(t.To, net)
}

// validateInputs checks the input list: at least one input and at most
// maxInputs, a spendable txid and a positive amount in each, and every
// scriptPubKey exactly the script the account's own format derives.
//
// Ownership is by format, not just by key: the same key produces different
// SegWit scripts, but an account owns only the script for its selected format.
func validateInputs(t TxIntent, ownScript []byte) error {
	if len(t.Inputs) == 0 {
		return fmt.Errorf("%w: intent has no inputs", chain.ErrIntentInvalid)
	}

	// The count is bounded before the list is walked: one input is one MPC
	// ceremony, so this is what stops a payload from ordering an unbounded
	// number of them.
	if len(t.Inputs) > maxInputs {
		return fmt.Errorf("%w: intent has %d inputs, at most %d are signed",
			chain.ErrIntentInvalid, len(t.Inputs), maxInputs)
	}

	seen := make(map[wire.OutPoint]int, len(t.Inputs))
	for j, input := range t.Inputs {
		hash, inputErr := validateInput(j, input, ownScript)
		if inputErr != nil {
			return inputErr
		}

		// The outpoint comparison runs on the decoded hash, never on the
		// txid string: chainhash.Decode accepts either hex case, so a
		// lowercase and an uppercase spelling are one outpoint, and a
		// duplicate would inflate the input total and hand a node a
		// transaction it refuses as bad-txns-inputs-duplicate. The refusal
		// names the two positions rather than the outpoint: an index is
		// what locates the offending input, and payload strings do not
		// travel in error messages.
		outpoint := wire.OutPoint{Hash: hash, Index: input.Vout}
		if firstAt, dup := seen[outpoint]; dup {
			return fmt.Errorf("%w: input %d spends the outpoint input %d already spends",
				chain.ErrIntentInvalid, j, firstAt)
		}

		seen[outpoint] = j
	}

	return nil
}

// validateInput checks one input against the account's own script: a
// well-formed txid, a positive amount, and a scriptPubKey exactly equal to
// the script the account's format derives. The decoded txid hash comes back
// so callers compare outpoints by value instead of by string spelling; err
// is nil only when the input is spendable by this account.
func validateInput(pos int, input Input, ownScript []byte) (chainhash.Hash, error) {
	// Length first: chainhash.NewHashFromStr left-pads a short hex string
	// with zeros rather than refusing it, so the 64-character rule is
	// enforced here, not delegated.
	//
	// Neither refusal repeats the txid back. It is payload content chosen
	// by whoever built the intent, and payload strings do not travel in
	// error messages; the input's index is what locates it, and the
	// lengths say what was wrong.
	if len(input.TxID) != txIDLen {
		return chainhash.Hash{}, fmt.Errorf("%w: input %d txid is %d characters, want %d hex characters",
			chain.ErrIntentInvalid, pos, len(input.TxID), txIDLen)
	}

	hash, hashErr := chainhash.NewHashFromStr(input.TxID)
	if hashErr != nil {
		return chainhash.Hash{}, fmt.Errorf("%w: decoding input %d txid: %w",
			chain.ErrIntentInvalid, pos, hashErr)
	}

	if input.Amount == 0 {
		return chainhash.Hash{}, fmt.Errorf("%w: input %d amount must be positive", chain.ErrIntentInvalid, pos)
	}

	if !bytes.Equal(input.ScriptPubKey, ownScript) {
		return chainhash.Hash{}, fmt.Errorf("%w: input %d is not an output of this account",
			chain.ErrInputForeign, pos)
	}

	return *hash, nil
}
