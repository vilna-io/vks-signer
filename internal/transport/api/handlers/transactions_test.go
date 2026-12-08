package handlers_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The read publishes the three fields that replaced the description lines:
// the family's typed view, the digests every signer in a quorum must compute
// identically, and the form the result will take.
//
// The handler is called directly rather than through a live server: what is
// under test is the mapping this operation makes, and the same response
// travelling over HTTP is the root package's own test. The name is the
// lint:handlers parity floor's: one
// TestHandler_<Operation> per contract operation, this one carrying
// GetTransaction's.
func TestHandler_GetTransaction(t *testing.T) {
	t.Parallel()

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-000000000501")
	service := &stubTransactions{item: transactionView(transactionID)}
	handler := handlers.NewHandler(dependenciesWith(service))

	answer, err := handler.GetTransaction(t.Context(),
		oas.GetTransactionParams{TransactionID: transactionID})
	require.NoError(t, err)

	got, ok := answer.(*oas.TransactionResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Equal(t, ids.IntentID(transactionID), service.asked,
		"the route's uuid did not reach the service as the typed intent id")

	require.True(t, got.Item.View.Value.IsEVMTransactionView(),
		"the stored view did not decode as the contract's evm member")
	require.Equal(t, oas.EVMTransferViewEVMActionView,
		got.Item.View.Value.EVMTransactionView.Action.Type)
	require.Equal(t, []string{"0x" + hex32(0xa1)}, got.Item.Digests)
	require.Equal(t, oas.ResultFormTransaction, got.Item.ResultForm.Value)
	require.Equal(t, "transfer", got.Item.Kind)
}

// Absence is the collection's state, not the request's failure, so it is the
// contract's typed 404 rather than an error the default handler renders.
func TestGetTransactionAnswersTheTypedNotFound(t *testing.T) {
	t.Parallel()

	service := &stubTransactions{findErr: errorz.TransactionNotFound}
	handler := handlers.NewHandler(dependenciesWith(service))

	answer, err := handler.GetTransaction(t.Context(),
		oas.GetTransactionParams{TransactionID: uuid.Must(uuid.NewV7())})
	require.NoError(t, err, "an absent transaction travelled as a handler error")

	_, ok := answer.(*oas.NotFoundProblem)
	require.True(t, ok, "unexpected response %T", answer)
}

// Each action route fixes its own verdict, and the DTO is what proves it: a
// route that sent the other word would produce a response that still looked
// right.
func TestEachTransactionActionFixesItsOwnVerdict(t *testing.T) {
	t.Parallel()

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-000000000502")

	cases := map[string]struct {
		call func(*handlers.Handler, context.Context) (any, error)
		want string
	}{
		"approve": {
			call: func(h *handlers.Handler, ctx context.Context) (any, error) {
				return h.ApproveTransaction(ctx,
					oas.ApproveTransactionParams{TransactionID: transactionID})
			},
			want: string(transactiondomain.DecisionApproved),
		},
		"reject": {
			call: func(h *handlers.Handler, ctx context.Context) (any, error) {
				return h.RejectTransaction(ctx,
					oas.RejectTransactionParams{TransactionID: transactionID})
			},
			want: string(transactiondomain.DecisionRejected),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			service := &stubTransactions{decided: transactionView(transactionID)}
			handler := handlers.NewHandler(dependenciesWith(service))

			answer, err := tc.call(handler, t.Context())
			require.NoError(t, err)

			got, ok := answer.(*oas.TransactionResponse)
			require.True(t, ok, "unexpected response %T", answer)
			require.True(t, got.Item.View.Value.IsEVMTransactionView())

			require.Equal(t, []transactionservice.DecideDTO{
				{TransactionID: transactionID, Decision: tc.want},
			}, service.decisions)
		})
	}
}

// The two action operations' primary paths: the route's id reaches the
// service, the decided row comes back as the response's item, and the answer
// is a typed 200. Which verdict each route fixes is
// TestEachTransactionActionFixesItsOwnVerdict's; the refusal ladders are
// TestEveryDecisionConflictIsTypedRatherThanAHandlerError's.
func TestHandler_ApproveTransaction(t *testing.T) {
	t.Parallel()

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-000000000503")
	service := &stubTransactions{decided: transactionView(transactionID)}
	handler := handlers.NewHandler(dependenciesWith(service))

	answer, err := handler.ApproveTransaction(t.Context(),
		oas.ApproveTransactionParams{TransactionID: transactionID})
	require.NoError(t, err)

	got, ok := answer.(*oas.TransactionResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, transactionID, got.Item.TransactionID)
}

func TestHandler_RejectTransaction(t *testing.T) {
	t.Parallel()

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-000000000504")
	service := &stubTransactions{decided: transactionView(transactionID)}
	handler := handlers.NewHandler(dependenciesWith(service))

	answer, err := handler.RejectTransaction(t.Context(),
		oas.RejectTransactionParams{TransactionID: transactionID})
	require.NoError(t, err)

	got, ok := answer.(*oas.TransactionResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, transactionID, got.Item.TransactionID)
}

// The collection's primary path: the page the service answered is the page
// the response carries, envelope included.
func TestHandler_ListTransactions(t *testing.T) {
	t.Parallel()

	service := &stubTransactions{
		pageItems: []view.TransactionView{transactionView(uuid.Must(uuid.NewV7()))},
		pagePager: parityPager(t),
	}
	handler := handlers.NewHandler(dependenciesWith(service))

	answer, err := handler.ListTransactions(t.Context(), oas.ListTransactionsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListTransactionsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Equal(t, int64(parityTotal), got.Pager.Total)
}

// ── the fixture ──────────────────────────────────────────────────────────

// stubTransactions is a hand-written stub: this file asserts
// on what crossed the boundary, which three recorded fields answer without a
// generated mock's ceremony.
type stubTransactions struct {
	item      view.TransactionView
	findErr   error
	decided   view.TransactionView
	asked     ids.IntentID
	decisions []transactionservice.DecideDTO
	pageItems []view.TransactionView
	pagePager paging.PagerParams
}

func (s *stubTransactions) Find(
	_ context.Context,
	_ auth.Principal,
	intentID ids.IntentID,
) (transactionservice.FindResp, error) {
	s.asked = intentID

	if s.findErr != nil {
		return transactionservice.FindResp{}, s.findErr
	}

	return transactionservice.FindResp{Item: s.item}, nil
}

// ListAndCount answers the file's canned page: TestHandler_ListTransactions
// is the one caller, and an empty zero value is what the other tests here —
// which never list — see.
func (s *stubTransactions) ListAndCount(
	_ context.Context,
	_ auth.Principal,
	_ transactionservice.ListDTO,
) (transactionservice.ListAndCountResp, error) {
	return transactionservice.ListAndCountResp{Items: s.pageItems, Pager: s.pagePager, Total: parityTotal}, nil
}

func (s *stubTransactions) DecideAuthenticated(
	_ context.Context,
	_ auth.Principal,
	dto transactionservice.DecideDTO,
) (transactionservice.DecideResp, error) {
	s.decisions = append(s.decisions, dto)

	return transactionservice.DecideResp{Item: s.decided}, nil
}

// dependenciesWith composes a handler whose other six ports are nil: this
// file exercises the transaction operations only, and a nil port that a test
// reached would panic rather than answer a zero value that passed for a
// result.
func dependenciesWith(service handlers.TransactionService) handlers.Dependencies {
	return handlers.Dependencies{Transactions: service}
}

// transactionView is one projected intent carrying an EVM transfer body, one
// digest and the transaction result form.
func transactionView(transactionID uuid.UUID) view.TransactionView {
	return view.TransactionView{
		TransactionID: transactionID,
		AccountID:     uuid.MustParse("01993c3c-0000-7000-8000-0000000005a0"),
		Kind:          "transfer",
		ChainGID:      "eip155:11155111",
		View: view.TransactionBodyView{Body: []byte(`{"family":"evm","action":{"kind":"transfer",` +
			`"chain_id":"11155111","payment":{"mode":"self","nonce":"3","gas_limit":"21000",` +
			`"max_fee_per_gas":"30000000000","max_priority_fee_per_gas":"1000000000"},` +
			`"event":{"to":"0x8B9EfAA487bAf75a37588fa9A1603c10aF5508c2","value":"1000"},` +
			`"built":null}}`)},
		ResultForm: "transaction",
		Digests:    []string{"0x" + hex32(0xa1)},
		IntentHash: "sha256:" + hex32(0x22),
		State:      "pending_decision",
		ReceivedAt: time.Unix(1_700_000_100, 0).UTC(),
		ExpiresAt:  time.Unix(1_700_000_400, 0).UTC(),
		CreatedAt:  time.Unix(1_700_000_100, 0).UTC(),
		UpdatedAt:  time.Unix(1_700_000_100, 0).UTC(),
	}
}

// hex32 renders 32 bytes of fill as lower-case hex — the shape the contract
// pins every digest and hash to.
func hex32(fill byte) string {
	const digits = "0123456789abcdef"

	out := make([]byte, 0, 64)
	for range 32 {
		out = append(out, digits[fill>>4], digits[fill&0x0f])
	}

	return string(out)
}
