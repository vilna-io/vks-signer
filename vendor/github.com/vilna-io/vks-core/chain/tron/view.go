package tron

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"
)

// tronTransactionView matches the signer TronTransactionView contract. Decimal
// amounts remain exact; expiration remains a JSON number, bounded at HTTP ingress.
type tronTransactionView struct {
	Family           string `json:"family"`
	Network          string `json:"network"`
	ExpirationUnixMs int64  `json:"expiration_unix_ms"`
	RefBlockBytes    string `json:"ref_block_bytes"`
	RefBlockHash     string `json:"ref_block_hash"`
	TimestampUnixMs  int64  `json:"timestamp_unix_ms"`
	Action           any    `json:"action"`
}

type transferView struct {
	Kind     string `json:"kind"`
	To       string `json:"to"`
	Amount   string `json:"amount"`
	FeeLimit string `json:"fee_limit"`
}
type tokenTransferView struct {
	Kind     string `json:"kind"`
	Token    string `json:"token"`
	To       string `json:"to"`
	Amount   string `json:"amount"`
	FeeLimit string `json:"fee_limit"`
}
type createView struct {
	Kind string `json:"kind"`
	To   string `json:"to"`
}
type resourceView struct {
	Kind     string   `json:"kind"`
	Resource Resource `json:"resource"`
	Amount   string   `json:"amount"`
}
type delegateView struct {
	Kind     string   `json:"kind"`
	To       string   `json:"to"`
	Resource Resource `json:"resource"`
	Amount   string   `json:"amount"`
}
type withdrawView struct {
	Kind string `json:"kind"`
}

type contractCallView struct {
	Kind     string `json:"kind"`
	To       string `json:"to"`
	Value    string `json:"value"`
	Data     string `json:"data"`
	FeeLimit string `json:"fee_limit"`
}

// actionView renders only signed fields from the same admitted decoded params
// that built raw_data. It cannot display caller descriptions or RPC estimates.
func actionView(p chain.Params) (any, error) {
	kind := string(p.Kind())
	switch v := p.(type) {
	case ContractCallParams:
		return contractCallView{
			Kind: kind, To: v.To, Value: strconv.FormatInt(v.Value, 10),
			Data: "0x" + hex.EncodeToString(v.Data), FeeLimit: strconv.FormatInt(v.FeeLimit, 10),
		}, nil
	case TransferParams:
		return transferView{kind, v.To, strconv.FormatUint(v.Amount, 10), strconv.FormatInt(feeLimit, 10)}, nil
	case TRC20TransferParams:
		return tokenTransferView{kind, v.Token, v.To, v.Amount, strconv.FormatInt(v.FeeLimit, 10)}, nil
	case AccountCreateParams:
		return createView{kind, v.To}, nil
	default:
		return resourceActionView(p)
	}
}

func resourceActionView(p chain.Params) (any, error) {
	kind := string(p.Kind())
	switch v := p.(type) {
	case StakeParams:
		return resourceView{kind, v.Resource, strconv.FormatInt(v.Amount, 10)}, nil
	case DelegateResourceParams:
		return delegateView{kind, v.To, v.Resource, strconv.FormatInt(v.Amount, 10)}, nil
	case UndelegateResourceParams:
		return delegateView{kind, v.To, v.Resource, strconv.FormatInt(v.Amount, 10)}, nil
	case UnstakeParams:
		return resourceView{kind, v.Resource, strconv.FormatInt(v.Amount, 10)}, nil
	case WithdrawUnstakedParams:
		return withdrawView{kind}, nil
	default:
		return nil, fmt.Errorf("%w: view params %T", chain.ErrParamsForeign, p)
	}
}

// View builds what a manager reads before approving i's preparation: the
// plan's own digest, taken from the same rebuild Prepare takes it from so
// View can never show a message different from what a signature will
// actually answer, and a JSON Body in the tron
// member's shape above. It goes through the one rebuildTransaction every
// signing path goes through -- one rebuild, one decode -- and refuses
// exactly what Prepare would refuse, in the same order: a family that
// cannot prepare a plan cannot view one either.
func View(acc chain.Account, i chain.Intent) (chain.View, error) {
	p, err := rebuildTransaction(acc, i)
	if err != nil {
		return chain.View{}, err
	}

	plan := p.signingPlan(acc)

	action, err := actionView(p.params)
	if err != nil {
		return chain.View{}, err
	}

	body, err := json.Marshal(tronTransactionView{
		Family:           string(protocol.FamilyTron),
		Network:          networkName(i.ChainGID),
		ExpirationUnixMs: p.raw.GetExpiration(),
		RefBlockBytes:    hex.EncodeToString(p.raw.GetRefBlockBytes()),
		RefBlockHash:     hex.EncodeToString(p.raw.GetRefBlockHash()),
		TimestampUnixMs:  p.raw.GetTimestamp(),
		Action:           action,
	})
	if err != nil {
		return chain.View{}, fmt.Errorf("encoding the tron transaction view: %w", err)
	}

	digests := make([][]byte, len(plan.Requests))
	for idx, request := range plan.Requests {
		digests[idx] = request.Message
	}

	return chain.View{
		Kind:    i.Kind,
		Form:    chain.FormTransaction,
		Digests: digests,
		Body:    body,
	}, nil
}
