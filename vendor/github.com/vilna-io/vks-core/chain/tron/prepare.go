package tron

import (
	"crypto/sha256"
	"fmt"

	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"github.com/vilna-io/vks-core/chain"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// signingLabel names the single signing request each Tron transaction produces.
const signingLabel = "transaction"

// feeLimit is the raw_data.FeeLimit this family always signs: java-tron
// requires none for a plain TRX transfer, only contract calls need one.
// buildRaw below writes it, and View renders it from the same constant --
// two sites reading one declaration, so a non-zero fee limit introduced at
// either cannot leave the manager's view and the raw_data actually signed
// disagreeing. No unit suffix: the unit is sun, fixed by this family.
const feeLimit = 0

// deterministicMarshal is the one encoding raw_data and the signed
// transaction are written with, in Prepare and in Assemble alike: the plan's
// digest is taken over these bytes, so the two sites must not be allowed to
// disagree about how the same message encodes. A function rather than a
// package variable, like the network tables: the options stay data spelled
// once, not state.
func deterministicMarshal() proto.MarshalOptions {
	return proto.MarshalOptions{
		NoUnkeyedLiterals: struct{}{},
		AllowPartial:      false,
		Deterministic:     true,
		UseCachedSize:     false,
	}
}

// buildRaw constructs the exact java-tron raw_data protobuf for a plain TRX
// transfer. owner and to are already-decoded 21-byte Tron addresses; callers
// derive the former from the account key and parse the latter from the intent.
func buildRaw(owner, to []byte, t TxIntent) (*core.TransactionRaw, error) {
	parameter, err := anypb.New(&core.TransferContract{
		OwnerAddress: owner,
		ToAddress:    to,
		Amount:       int64(t.Amount),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: encoding TransferContract: %w", chain.ErrIntentInvalid, err)
	}

	return &core.TransactionRaw{
		RefBlockBytes: t.RefBlockBytes,
		RefBlockNum:   0,
		RefBlockHash:  t.RefBlockHash,
		Expiration:    t.ExpirationUnixMs,
		Auths:         nil,
		Data:          nil,
		Contract: []*core.Transaction_Contract{
			{
				Type:         core.Transaction_Contract_TransferContract,
				Parameter:    parameter,
				Provider:     nil,
				ContractName: nil,
				PermissionId: 0,
			},
		},
		Scripts:   nil,
		Timestamp: t.TimestampUnixMs,
		FeeLimit:  feeLimit,
	}, nil
}

// prepared is everything one valid intent determines: the decoded intent,
// the raw_data protobuf built from it, and the digest a signature answers.
// Prepare, View and Assemble all rebuild the same struct, so all three see
// the same transaction -- and View reads the intent's own fields off that
// rebuild instead of decoding the payload a second time behind Prepare's
// back.
type prepared struct {
	params chain.Params
	raw    *core.TransactionRaw
	digest [32]byte
}

// signingPlan is the plan Tron's single request forms, spelled once for the
// two callers that need it: Prepare returns it, and View takes its digests
// from it.
func (p prepared) signingPlan(acc chain.Account) chain.SigningPlan {
	return chain.SigningPlan{
		Account: acc,
		Requests: []chain.SigningRequest{
			{Index: 0, Message: p.digest[:], Label: signingLabel},
		},
	}
}

// rebuildTransaction admits the account, validates it, derives owner_address
// from the account's public key, then hashes deterministic raw_data bytes.
// Prepare, View and Assemble all use this path so an intent cannot be swapped
// after its signing plan was approved.
func rebuildTransaction(acc chain.Account, i chain.Intent) (prepared, error) {
	err := admitAccount(acc, i.ChainGID)
	if err != nil {
		return prepared{}, err
	}

	err = validateAccount(acc)
	if err != nil {
		return prepared{}, err
	}

	params, err := DecodeParams(i)
	if err != nil {
		return prepared{}, err
	}
	if native, ok := params.(TransferParams); ok {
		_, err = validateNativeIntent(TxIntent(native))
		if err != nil {
			return prepared{}, err
		}
	}
	owner, err := rawAddress(acc.PublicKey)
	if err != nil {
		return prepared{}, err
	}
	raw, err := rawForParams(owner, params)
	if err != nil {
		return prepared{}, err
	}

	encoded, err := deterministicMarshal().Marshal(raw)
	if err != nil {
		return prepared{}, fmt.Errorf("%w: encoding raw_data: %w", chain.ErrIntentInvalid, err)
	}

	return prepared{params: params, raw: raw, digest: sha256.Sum256(encoded)}, nil
}

// Prepare rebuilds raw_data solely from the structured intent and account,
// then returns its SHA-256 digest as Tron's single signing request.
func Prepare(acc chain.Account, i chain.Intent) (chain.SigningPlan, error) {
	p, err := rebuildTransaction(acc, i)
	if err != nil {
		return chain.SigningPlan{}, err
	}

	return p.signingPlan(acc), nil
}

// rawForParams preserves the native builder and gives each new action exactly
// one contract. All parameters have passed the typed decoder's static rules.
func rawForParams(owner []byte, p chain.Params) (*core.TransactionRaw, error) {
	if native, ok := p.(TransferParams); ok {
		to, err := AddressBytes(native.To)
		if err != nil {
			return nil, err
		}

		return buildRaw(owner, to, TxIntent(native))
	}
	contract, err := buildActionContract(owner, p)
	if err != nil {
		return nil, err
	}
	ref, err := actionReference(p)
	if err != nil {
		return nil, err
	}
	raw := &core.TransactionRaw{
		RefBlockBytes: ref.RefBlockBytes,
		RefBlockHash:  ref.RefBlockHash,
		Timestamp:     ref.TimestampUnixMs,
		Expiration:    ref.ExpirationUnixMs,
		Contract:      []*core.Transaction_Contract{contract},
		RefBlockNum:   0,
		Auths:         nil,
		Data:          nil,
		Scripts:       nil,
		FeeLimit:      0,
	}
	if token, ok := p.(TRC20TransferParams); ok {
		raw.FeeLimit = token.FeeLimit
	}
	if call, ok := p.(ContractCallParams); ok {
		raw.FeeLimit = call.FeeLimit
	}

	return raw, nil
}
