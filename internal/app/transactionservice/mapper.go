package transactionservice

import (
	"errors"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// RespMapper is the domain→view direction : pure projection,
// so no method here can fail. It exposes only what Service calls; the
// per-transaction conversion stays unexported.
type RespMapper interface {
	ToOneResp(value *transactiondomain.Transaction) OneResp
	ToListAndCountResp(
		values []*transactiondomain.Transaction,
		pager paging.PagerParams,
		total int64,
	) ListAndCountResp
}

type respMapper struct{}

func NewRespMapper() RespMapper { return &respMapper{} }

func (*respMapper) ToOneResp(value *transactiondomain.Transaction) OneResp {
	return OneResp{Item: view.ToTransactionView(value)}
}

func (*respMapper) ToListAndCountResp(
	values []*transactiondomain.Transaction,
	pager paging.PagerParams,
	total int64,
) ListAndCountResp {
	return ListAndCountResp{
		Items: view.ToTransactionViews(values),
		Pager: pager,
		Total: int(total),
	}
}

// DomainMapper validates filters, decisions and canonical intent bytes at the
// DTO→domain boundary.
type DomainMapper interface {
	ToFilter(dto Filter) ([]transactiondomain.State, error)
	ToDecision(dto DecideDTO) (transactiondomain.Decision, error)
	ToIntent(intentBytes []byte) (artifacts.TransactionIntent, error)
}

type domainMapper struct{}

func NewDomainMapper() DomainMapper { return &domainMapper{} }

// ToDecision refuses a verdict this service does not know BEFORE the
// transaction is read. An unknown verdict compared against a stored one would
// read as "different", so a manager's typo would come back as a conflict on a
// decision nobody made.
func (*domainMapper) ToDecision(dto DecideDTO) (transactiondomain.Decision, error) {
	decision, err := transactiondomain.ParseDecision(dto.Decision)
	if err != nil {
		return decision, werr.Wrapf(
			errors.Join(errorz.TransactionDecisionInvalid, err),
			"a transaction decision is either an approval or a rejection",
		)
	}

	return decision, nil
}

// ToIntent decodes the canonical intent bytes. It is this package's one
// decoder of them, so the announce path and the decision path cannot come to
// read one artifact two ways.
//
// What it does NOT do is classify the failure, and that is deliberate: the
// same malformed bytes mean different things on the two paths. On the
// announce path they are untrusted input from a Hub and the answer is a
// refusal of the intent; on the decision path they are bytes this signer
// itself stored, and the answer names the row. Each caller wraps this error
// with its own sentinel, and the cause stays reachable through errors.Is
// either way.
func (*domainMapper) ToIntent(intentBytes []byte) (artifacts.TransactionIntent, error) {
	intent, err := artifacts.DecodeTransactionIntent(intentBytes)
	if err != nil {
		return artifacts.TransactionIntent{}, werr.Wrapf(err, "decoding the canonical transaction intent")
	}

	return *intent, nil
}

// ToFilter validates each raw state through the domain parser.
func (*domainMapper) ToFilter(dto Filter) ([]transactiondomain.State, error) {
	states := make([]transactiondomain.State, 0, len(dto.States))
	for _, raw := range dto.States {
		state, err := transactiondomain.ParseState(raw)
		if err != nil {
			return nil, werr.Wrapf(errors.Join(errorz.TransactionStateInvalid, err), "invalid collection state")
		}
		states = append(states, state)
	}

	return states, nil
}
