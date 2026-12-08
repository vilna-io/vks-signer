package encode_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/go-faster/jx"
	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The union is chosen by the STORED body's own "family" key and by nothing
// else. cmd/api links no chain family, so the
// discriminator on the document is the whole of what it has to go on — and a
// transport that guessed from the chain id instead would read a Tron view as
// an EVM one the first time the two disagreed.
//
// One case per family: three bodies in, three members out.
func TestTransactionViewSelectsTheMemberItsFamilyNames(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body string
		want oas.TransactionViewType
	}{
		"evm": {
			body: `{"family":"evm","action":{"kind":"transfer","chain_id":"11155111",` +
				`"payment":{"mode":"self","nonce":"7","gas_limit":"21000",` +
				`"max_fee_per_gas":"30000000000","max_priority_fee_per_gas":"1000000000"},` +
				`"event":{"to":"0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2","value":"1000"},` +
				`"built":null}}`,
			want: oas.EVMTransactionViewTransactionView,
		},
		"tron": {
			body: `{"family":"tron","action":{"kind":"transfer","to":"TJdhciHfT8rDTttqDAwA9cinMaxm1JkvNw",` +
				`"amount":"25000000","fee_limit":"150000000"},` +
				`"ref_block_bytes":"0102","ref_block_hash":"030405060708090a","timestamp_unix_ms":0,` +
				`"expiration_unix_ms":1757000000000,"network":"Nile (tron:3448148188)"}`,
			want: oas.TronTransactionViewTransactionView,
		},
		"bitcoin": {
			body: bitcoinBodyWithVsize,
			want: oas.BitcoinTransactionViewTransactionView,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			item, err := encode.ToTransaction(transactionWithBody(tc.body))
			require.NoError(t, err)

			require.False(t, item.View.IsNull(), "a viewed intent encoded a null view")
			require.Equal(t, tc.want, item.View.Value.Type,
				"the stored body's family did not select the contract's own member")
		})
	}
}

// A body this build cannot read is this signer's own defect and is answered as
// one: the row was written by a build that agreed with this one about the
// shape, so the disagreement is between two of our versions and never
// something a caller sent. The four cases below are the shapes a stored body
// can be unreadable in.
func TestTransactionViewRefusesABodyThisContractCannotRead(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"a family this contract does not declare": `{"family":"solana","message":"…"}`,
		"a body that is not JSON at all":          `not json`,
		"a bitcoin view without its vsize":        bitcoinBodyLackingVsize,
	}

	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := encode.ToTransaction(transactionWithBody(body))
			require.ErrorIs(t, err, errorz.BackendFailure,
				"an unreadable stored view was answered as something other than this signer's own defect")
		})
	}
}

// The three fields the typed view brought with it, rendered the way the
// contract publishes them: the digests as "0x" and lower-case hex in plan
// order, and the result form as the family's own word.
func TestTransactionCarriesTheDigestsAndTheResultForm(t *testing.T) {
	t.Parallel()

	value := transactionWithBody(tronBody)
	value.Digests = []string{"0x" + evenHex(0xaa), "0x" + evenHex(0xbb)}
	value.ResultForm = "ingredient"

	item, err := encode.ToTransaction(value)
	require.NoError(t, err)

	require.Equal(t, value.Digests, item.Digests, "the digests were reordered or rewritten")
	require.False(t, item.ResultForm.IsNull())
	require.Equal(t, oas.ResultFormIngredient, item.ResultForm.Value)
	require.Equal(t, "transfer", item.Kind,
		"the action name is a stable string this signer stores, not an enum this contract owns")
}

// Refused intents have null view/result form and an empty digest array.
// Check serialized JSON because a zero wrapper can encode as {} instead of null.
func TestARefusedIntentEncodesANullViewAndFormAndNoDigests(t *testing.T) {
	t.Parallel()

	item, err := encode.ToTransaction(refusedTransaction())
	require.NoError(t, err)

	require.True(t, item.View.IsNull(), "a refused intent carries a view")
	require.True(t, item.ResultForm.IsNull(), "a refused intent carries a result form")

	// The contract's own validator, because "required and nullable" is a pair
	// of rules a hand-written assertion gets half of.
	require.NoError(t, item.Validate(), "the refused intent does not satisfy the contract")

	body := encodeToWire(t, item)

	require.JSONEq(t, `null`, gjsonRaw(t, body, "view"),
		"the view reached the wire as something other than null")
	require.JSONEq(t, `null`, gjsonRaw(t, body, "result_form"),
		"the result form reached the wire as something other than null")
	require.JSONEq(t, `[]`, gjsonRaw(t, body, "digests"),
		"a refused intent published digests, or published null where the contract declares an array")
}

// The other direction, which is the half a fix like this loses first: a row
// that HAS a view still renders one, and neither field is null.
func TestAViewedIntentEncodesNeitherNullNorAnEmptyDigestList(t *testing.T) {
	t.Parallel()

	value := transactionWithBody(tronBody)

	item, err := encode.ToTransaction(value)
	require.NoError(t, err)

	require.False(t, item.View.IsNull(), "a viewed intent lost its view")
	require.False(t, item.ResultForm.IsNull(), "a viewed intent lost its result form")
	require.Equal(t, oas.ResultFormTransaction, item.ResultForm.Value)
	require.NotEmpty(t, item.Digests)
	require.NoError(t, item.Validate())

	body := encodeToWire(t, item)
	require.NotEqual(t, "null", gjsonRaw(t, body, "view"))
	require.NotEqual(t, "null", gjsonRaw(t, body, "result_form"))
}

// And the page: one refused row among viewed ones renders the whole page.
// Before the fix the first unreadable body aborted ToTransactions, so a single
// refusal made the collection a 500 for every row in it.
func TestAPageWithARefusedIntentStillRendersEveryRow(t *testing.T) {
	t.Parallel()

	viewed := transactionWithBody(tronBody)

	items, err := encode.ToTransactions([]view.TransactionView{viewed, refusedTransaction(), viewed})
	require.NoError(t, err, "one refused row cost the whole page")
	require.Len(t, items, 3)

	require.False(t, items[0].View.IsNull())
	require.True(t, items[1].View.IsNull())
	require.False(t, items[2].View.IsNull())
}

// A body that is genuinely unreadable is still this signer's own defect, and
// still aborts. The fix admits the ABSENCE of a view, not a broken one.
func TestAnUnreadableBodyStillAbortsThePage(t *testing.T) {
	t.Parallel()

	_, err := encode.ToTransactions([]view.TransactionView{transactionWithBody(`{"family":"solana"}`)})
	require.ErrorIs(t, err, errorz.BackendFailure)
}

// refusedTransaction is the row the announce path stores for an intent the
// family refused: terminal, with the failure code that names why, and with
// the zero view it was inserted with — no body, no digests, no form.
func refusedTransaction() view.TransactionView {
	value := transactionWithBody("")
	value.View = view.TransactionBodyView{Body: nil}
	value.ResultForm = ""
	value.Digests = nil
	value.State = "failed"
	value.FailureCode = null.From(refusalCode)

	return value
}

//nolint:gochecknoglobals // the address of a constant string, which Go does not take.
var refusalCode = "INTENT_INVALID"

// encodeToWire renders item the way the generated server does — the contract's
// own encoder, not encoding/json, because the two disagree on exactly the
// question these tests ask: a nullable wrapper's zero value.
func encodeToWire(t *testing.T, item oas.Transaction) string {
	t.Helper()

	encoder := new(jx.Encoder)
	item.Encode(encoder)

	return encoder.String()
}

// gjsonRaw returns one top-level field of a JSON object as its raw text, so a
// test can tell null from {} and from an absent key.
func gjsonRaw(t *testing.T, body, field string) string {
	t.Helper()

	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(body), &fields))

	raw, ok := fields[field]
	require.True(t, ok, "the response carries no %q field at all", field)

	return string(raw)
}

// bitcoinTxID is a 64-character hex txid: the contract's own pattern for the
// field, so a fixture shorter than one would be refused by the schema rather
// than by the assertion under test.
const bitcoinTxID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const tronBody = `{"family":"tron","action":{"kind":"transfer","to":"T","amount":"1","fee_limit":"1"},` +
	`"ref_block_bytes":"0102","ref_block_hash":"030405060708090a","timestamp_unix_ms":0,` +
	`"expiration_unix_ms":1,"network":"Nile (tron:3448148188)"}`

const bitcoinBodyHead = `{"family":"bitcoin","action":{"kind":"transfer","version":2,"lock_time":0,` +
	`"inputs":[{"txid":"` + bitcoinTxID + `","vout":0,"amount":"150000",` +
	`"script_pubkey":"0014751e76e8199196d454941c45d1b3a323f1433bd6","sequence":4294967293}],` +
	`"outputs":[{"address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","amount":"100000",` +
	`"script_pubkey":"0014751e76e8199196d454941c45d1b3a323f1433bd6"}],"fee":"50000"`

const bitcoinBodyTail = `},"network":"testnet4 (bip122:00000000da84f2bafbbc53dee25a72ae)"}`

const (
	bitcoinBodyWithVsize    = bitcoinBodyHead + `,"vsize":209` + bitcoinBodyTail
	bitcoinBodyLackingVsize = bitcoinBodyHead + bitcoinBodyTail
)

// transactionWithBody is one projected intent carrying body and nothing else
// of interest: every field this file does not assert on is filled with a
// valid value, so the schema's own constraints cannot fail a case about the
// view.
func transactionWithBody(body string) view.TransactionView {
	return view.TransactionView{
		TransactionID: uuid.MustParse("01993c3c-0000-7000-8000-000000000401"),
		AccountID:     uuid.MustParse("01993c3c-0000-7000-8000-000000000402"),
		Kind:          "transfer",
		ChainGID:      "eip155:11155111",
		View:          view.TransactionBodyView{Body: []byte(body)},
		ResultForm:    "transaction",
		Digests:       []string{"0x" + evenHex(0x11)},
		IntentHash:    "sha256:" + evenHex(0x22),
		State:         "pending_decision",
		ReceivedAt:    time.Unix(1_700_000_100, 0).UTC(),
		ExpiresAt:     time.Unix(1_700_000_400, 0).UTC(),
		CreatedAt:     time.Unix(1_700_000_100, 0).UTC(),
		UpdatedAt:     time.Unix(1_700_000_100, 0).UTC(),
	}
}

// evenHex renders 32 bytes of fill as lower-case hex — the shape the contract
// pins every digest and hash to, and the only width any of them takes.
func evenHex(fill byte) string {
	const digits = "0123456789abcdef"

	out := make([]byte, 0, 64)
	for range 32 {
		out = append(out, digits[fill>>4], digits[fill&0x0f])
	}

	return string(out)
}

func TestParticipationCompletedEncodesAsAResultlessContractState(t *testing.T) {
	t.Parallel()
	value := transactionWithBody(bitcoinBodyWithVsize)
	value.State = "participation_completed"
	got, err := encode.ToTransaction(value)
	require.NoError(t, err)
	require.Equal(t, oas.TransactionStateParticipationCompleted, got.State)
	require.Equal(t, oas.ResultFormTransaction, got.ResultForm.Value)
	require.False(t, got.ResultForm.Null)
	require.False(t, got.TransactionHash.IsSet())
	require.False(t, got.ResultPayloadHash.IsSet())
}
