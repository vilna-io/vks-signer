package bitcoin

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// TransferParams supplies the recipient, amount, inputs and change for NewIntent.
// The chain identifier is supplied separately to NewIntent: Bitcoin payloads
// and BIP-143 signature hashes do not commit to a chain identifier.
//
// NewIntent enforces encoding limits and duplicate-outpoint checks.
// Prepare and View validate the decoded transaction.
type TransferParams struct {
	To     string  // recipient address in the chain id's network encoding
	Amount uint64  // in satoshi, > 0
	Inputs []Input // at least one, every one the account's own format's script
	Change uint64  // in satoshi; 0 means no change output
}

// Family reports the family these params belong to.
func (TransferParams) Family() protocol.Family { return protocol.FamilyBitcoin }

// Kind reports what the intent asks for: ActionTransfer.Kind(), the one
// action this package mints. nonce_init is Solana-only.
func (TransferParams) Kind() protocol.IntentKind { return ActionTransfer.Kind() }

// Form reports the shape Assemble will eventually hand back for an intent
// built from these params: always FormTransaction. Bitcoin has no
// ingredient form -- every prepared plan signs a
// broadcast-ready transaction, never a codec a sponsor's envelope consumes.
func (TransferParams) Form() chain.Form { return chain.FormTransaction }

// NewIntent builds the transfer intent p describes for the network chainGID
// names. The refusal order is deliberate, and chaintest.Run's checkActions
// is what pins it: Family first (chain.ErrParamsForeign), then Kind against
// Actions() (chain.ErrKindUnsupported), and only then the type-assert to
// this package's own TransferParams. A version that type-asserted first
// would refuse a value whose Family() is this family's own but whose
// Kind() is not (chaintest's foreignKindParams) with ErrParamsForeign,
// which is the wrong sentinel: that value exists precisely to prove
// Actions() is what NewIntent's admission actually consults, not merely
// that its params type is closed (checkForeignParams' job, a distinct
// check).
//
// A params value carrying no value at all -- a nil chain.Params, or a
// typed nil pointer to a params type, which is NOT a nil interface -- is
// refused here too, by chain.NilParams rather than by a bare `p == nil`:
// the accessors below have value receivers, so a `(*TransferParams)(nil)`
// that got past the guard would panic on the very next line instead of
// earning the ErrParamsForeign every other value this family does not own
// earns.
//
// Chain id admission runs after the type-assert, against the family's whole
// bip122 table: Bitcoin has several address formats, and
// NewIntent receives no format, so which references the account's format
// admits -- a mainnet format names one reference, a -testnet format three
// -- is not this method's answer to give. That per-format admission lives
// in the two doors that know the account: Set.Resolve at the caller's door,
// and this family's own admitAccount at the head of the rebuild path.
// NewIntent itself refuses only what the table refuses; the recipient's
// decoding under the intent's chain id is checked later still. NewIntent
// also refuses a params shape the payload could not survive (more than
// maxInputs inputs, an outpoint spent twice -- chain.ErrIntentInvalid for
// both), and encodes the payload with the package's canonical form.
//
// Network admission precedes payload construction; the chain ID is wrapper-only.
func NewIntent(chainGID string, p chain.Params) (chain.Intent, error) {
	if chain.NilParams(p) || p.Family() != protocol.FamilyBitcoin {
		return chain.Intent{}, fmt.Errorf("%w: this family builds intents only from its own TransferParams, got %T",
			chain.ErrParamsForeign, p)
	}

	if !slices.Contains((Family{}).Actions(), p.Kind()) {
		return chain.Intent{}, fmt.Errorf("%w: %q is not a kind this family declares in Actions()",
			chain.ErrKindUnsupported, p.Kind())
	}
	switch params := p.(type) {
	case TransactionParams:
		return newTransactionIntent(chainGID, params)
	case TransferParams:
		return newTransferIntent(chainGID, params)
	default:
		return chain.Intent{}, fmt.Errorf("%w: kind %q must carry this package's own params, got %T",
			chain.ErrParamsForeign, p.Kind(), p)
	}
}

func newTransferIntent(chainGID string, params TransferParams) (chain.Intent, error) {
	err := admitChainGID(chainGID)
	if err != nil {
		return chain.Intent{}, err
	}
	err = checkParamsShape(params)
	if err != nil {
		return chain.Intent{}, err
	}
	payload, err := EncodeIntent(TxIntent{
		Inputs: params.Inputs,
		To:     params.To,
		Amount: params.Amount,
		Change: params.Change,
	})
	if err != nil {
		return chain.Intent{}, fmt.Errorf("encoding the intent payload: %w", err)
	}

	return chain.Intent{
		ChainGID: chainGID,
		Kind:     params.Kind(),
		Payload:  payload,
	}, nil
}

func newTransactionIntent(chainGID string, params TransactionParams) (chain.Intent, error) {
	err := admitChainGID(chainGID)
	if err != nil {
		return chain.Intent{}, err
	}
	err = checkTransactionShape(params)
	if err != nil {
		return chain.Intent{}, err
	}
	payload, err := EncodeTransaction(params)
	if err != nil {
		return chain.Intent{}, err
	}

	return chain.Intent{ChainGID: chainGID, Kind: params.Kind(), Payload: payload}, nil
}

// admitChainGID checks the chain id against the family's whole bip122
// table: it must parse as CAIP-2, name this family's namespace, and name a
// reference the table carries. This is NewIntent's admission and nothing
// more -- Networks' per-format split of the same table is a different
// question; see NewIntent.
func admitChainGID(chainGID string) error {
	_, _, err := paramsFor(chainGID)

	return err
}

// checkParamsShape refuses, at construction, the two input-list shapes a
// payload could not survive: more than maxInputs entries, and one outpoint
// spent twice. Both are chain.ErrIntentInvalid at the decoded layer too
// (rebuildIntent re-checks them on the payload it receives, because the
// signer cannot trust how it was produced); stating them here as well keeps
// a caller that builds through NewIntent from encoding an intent no signer
// would ever sign.
func checkParamsShape(params TransferParams) error {
	if len(params.Inputs) > maxInputs {
		return fmt.Errorf("%w: intent has %d inputs, at most %d are signed",
			chain.ErrIntentInvalid, len(params.Inputs), maxInputs)
	}

	seen := make(map[outpointKey]struct{}, len(params.Inputs))
	for i, input := range params.Inputs {
		// The outpoint is spelled case-insensitively: a txid's two hex
		// cases are one outpoint, and a hub that respells the duplicate
		// rather than repeating it byte for byte must not slip past on a
		// technicality. The decoded-hash comparison in validateInputs
		// remains the authoritative check -- this is the same rule at the
		// construction door.
		key := outpointKey{txid: strings.ToLower(input.TxID), vout: input.Vout}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: input %d spends an outpoint an earlier input already spends",
				chain.ErrIntentInvalid, i)
		}

		seen[key] = struct{}{}
	}

	return nil
}

// outpointKey is one input's identity for the duplicate check: the txid,
// case-folded, and the outpoint index.
type outpointKey struct {
	txid string
	vout uint32
}
