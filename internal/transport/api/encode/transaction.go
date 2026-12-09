package encode

import (
	"encoding/json"
	"errors"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// ToTransaction renders one signing intent as the contract publishes it.
//
// It is the one projection in this package that can fail, and the reason is
// the view: the family's JSON is carried opaquely from the moment the family
// wrote it, so this is where it is finally read. Everything else here is a
// field-for-field widening that cannot.
func ToTransaction(value view.TransactionView) (oas.Transaction, error) {
	viewed, form, err := toTransactionView(value)
	if err != nil {
		return oas.Transaction{}, err
	}

	return oas.Transaction{
		TransactionID:        value.TransactionID,
		AccountID:            value.AccountID,
		Kind:                 value.Kind,
		ChainGid:             value.ChainGID,
		View:                 viewed,
		ResultForm:           form,
		Digests:              digestList(value.Digests),
		IntentHash:           oas.Hash(value.IntentHash),
		State:                oas.TransactionState(value.State),
		Decision:             optTransactionDecision(value.Decision),
		DecisionSource:       optDecisionSource(value.DecisionSource),
		DecisionArtifactHash: optHash(value.DecisionArtifactHash),
		SigningAttemptID:     optUUID(value.SigningAttemptID),
		TransactionHash:      optTransactionHash(value.TransactionHash),
		ResultPayloadHash:    optHash(value.ResultPayloadHash),
		FailureCode:          optStringNull(value.FailureCode),
		FailureDetail:        optStringNull(value.FailureDetail),
		ReceivedAt:           value.ReceivedAt,
		ExpiresAt:            value.ExpiresAt,
		DecidedAt:            optDateTime(value.DecidedAt),
		CreatedAt:            value.CreatedAt,
		UpdatedAt:            value.UpdatedAt,
	}, nil
}

// toTransactionView decodes the stored view body into the contract's own
// union, and answers the result form beside it because the two are null
// together or not at all.
//
// The body is the family's JSON, computed by cmd/signer at announcement time
// and stored in the shape this contract declares, so
// nothing here builds a view: it reads the union's own "family" discriminator
// off the object and decodes the member that discriminator names. That is the
// whole reason cmd/api links no chain family — it would need go-ethereum to
// render a document already rendered.
//
// A row with NO view is not a failure and is not this signer's defect: an
// intent refused at ingress is stored before the family is ever asked
// so there is nothing to decode and the contract
// declares both fields nullable for exactly that row (signer/v0.7.0). It is
// answered as JSON null through SetToNull rather than as a zero value — a
// zero NilTransactionView serialises as {}, which is a view that says nothing
// rather than the absence of one.
//
// A body that does not decode IS this signer's own defect and is still
// answered as one: the row was written by a build that agreed with this one
// about the shape, so the disagreement is between two of our own versions and
// never something a caller sent.
func toTransactionView(value view.TransactionView) (oas.NilTransactionView, oas.NilResultForm, error) {
	var (
		viewed oas.NilTransactionView
		form   oas.NilResultForm
	)

	if value.View.Absent() {
		viewed.SetToNull()
		form.SetToNull()

		return viewed, form, nil
	}

	member, err := decodeTransactionMember(value.View.Body)
	if err != nil {
		return viewed, form, err
	}

	viewed.SetTo(member)
	form.SetTo(oas.ResultForm(value.ResultForm))

	return viewed, form, nil
}

// digestList renders the plan's messages as the contract requires them: an
// array, always, empty when there are none.
//
// The empty slice is not decoration and not a Go idiom being tidied. The
// generated validator refuses a nil slice outright ("digests (nil is invalid
// value)") because the field is required, so a refused intent — which asked
// for no signature and therefore has no digest — would fail its own contract
// on the way out. minItems is 0 since signer/v0.7.0, which is what makes the
// empty array legal at all.
func digestList(values []string) []string {
	if values == nil {
		return []string{}
	}

	return values
}

// decodeTransactionMember reads the union's own "family" discriminator off the
// stored object and decodes the member it names.
func decodeTransactionMember(body []byte) (oas.TransactionView, error) {
	var discriminator struct {
		Family string `json:"family"`
	}

	err := json.Unmarshal(body, &discriminator)
	if err != nil {
		return oas.TransactionView{}, werr.Wrapf(
			errors.Join(errorz.BackendFailure, err),
			"reading the family of the stored transaction view",
		)
	}

	switch oas.TransactionViewType(discriminator.Family) {
	case oas.EVMTransactionViewTransactionView:
		return decodeTransactionView(body, oas.NewEVMTransactionViewTransactionView)
	case oas.TronTransactionViewTransactionView:
		return decodeTransactionView(body, oas.NewTronTransactionViewTransactionView)
	case oas.BitcoinTransactionViewTransactionView:
		return decodeTransactionView(body, oas.NewBitcoinTransactionViewTransactionView)
	default:
		return oas.TransactionView{}, werr.Wrapf(
			errorz.BackendFailure,
			"the stored transaction view names no family this contract declares",
		)
	}
}

// decodeTransactionView decodes body as one union member and wraps it with the
// generated constructor for that member. It is generic because the three arms
// above differ in exactly two things — the member type and its constructor —
// and writing them out three times is where a copied arm decodes one member
// into another's wrapper.
//
// A key the contract does not declare is refused, and it is ogen that refuses
// it: every member type carries its own UnmarshalJSON over a generated Decode
// that answers `unexpected field "x"`. json.Decoder.DisallowUnknownFields
// would be inert here for that same reason — encoding/json hands the whole
// object to the Unmarshaler and never inspects its keys — so it is not set,
// and the strictness this relies on is the generated decoder's own. It
// matters because the stored body and this contract are two versions of one
// shape, and a key silently dropped is a field the manager was meant to read
// and does not.
func decodeTransactionView[T any](body []byte, wrap func(T) oas.TransactionView) (oas.TransactionView, error) {
	var member T

	err := json.Unmarshal(body, &member)
	if err != nil {
		return oas.TransactionView{}, werr.Wrapf(
			errors.Join(errorz.BackendFailure, err),
			"decoding the stored transaction view",
		)
	}

	return wrap(member), nil
}

// ToTransactions preserves storage order and fails rather than publishing a
// partial page for malformed stored data. Missing views on refused intents are
// valid and encode as null.
func ToTransactions(values []view.TransactionView) ([]oas.Transaction, error) {
	items := make([]oas.Transaction, len(values))

	for index, value := range values {
		item, err := ToTransaction(value)
		if err != nil {
			return nil, err
		}

		items[index] = item
	}

	return items, nil
}

// ToTransactionResponse renders one transaction.
func ToTransactionResponse(value view.TransactionView) (*oas.TransactionResponse, error) {
	item, err := ToTransaction(value)
	if err != nil {
		return nil, err
	}

	return &oas.TransactionResponse{Item: item}, nil
}

// ToTransactionList renders one page of transactions with the resolved page it
// came from.
func ToTransactionList(
	items []view.TransactionView,
	pager paging.PagerParams,
	total int,
) (*oas.ListTransactionsResponse, error) {
	rendered, err := ToTransactions(items)
	if err != nil {
		return nil, err
	}

	return &oas.ListTransactionsResponse{Items: rendered, Pager: ToPager(pager, total)}, nil
}
