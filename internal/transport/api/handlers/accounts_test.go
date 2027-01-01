package handlers_test

// The parity floor the lint:handlers task holds up
// for the account operations: one test named TestHandler_<Operation> per
// contract operation, each pinning only the operation's primary decode -> one
// application call -> encode path. The deeper per-branch behavior of this
// surface lives in the root package's tests over the same handlers.

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/view"
)

// parityTotal is the collection total the list operations' stubs answer with.
const parityTotal = 1

// parityPager is the resolved page the list operations' stubs answer with, the
// same value every list test in this package asserts through the encoded
// response.
func parityPager(t *testing.T) paging.PagerParams {
	t.Helper()

	pager, err := paging.Rules[string]{
		MaxLimit: 100, DefaultLimit: 50, DefaultOrder: "created_at",
		AllowedOrder: []string{"created_at"},
	}.MustValid().New(50, 1, "created_at", true)
	require.NoError(t, err)

	return pager.ToPagerParams()
}

// parityAccount is one projected account row, complete enough for the
// contract's account projection: the provisioning axes (address, certificate
// hash, failure code) stay absent, which is the active row's own shape.
func parityAccount(accountID uuid.UUID) view.AccountView {
	return view.AccountView{
		AccountID:     accountID,
		VaultID:       uuid.MustParse("01993c3c-0000-7000-8000-0000000005a0"),
		AddressFormat: "eip55",
		ChainFamily:   "evm",
		Suite:         "cb-mpc-cmp",
		KeyEpoch:      1,
		State:         "active",
		PublicKey:     []byte{0x02, 0x01},
		CreatedAt:     time.Unix(1_700_000_100, 0).UTC(),
		UpdatedAt:     time.Unix(1_700_000_100, 0).UTC(),
	}
}

// stubAccounts is the account half of the manager surface as these tests see
// it: the read answers one canned row or one canned page.
type stubAccounts struct {
	item  view.AccountView
	items []view.AccountView
	pager paging.PagerParams
	asked ids.AccountID
}

func (s *stubAccounts) Find(
	_ context.Context,
	_ auth.Principal,
	accountID ids.AccountID,
) (accountservice.FindResp, error) {
	s.asked = accountID

	return accountservice.FindResp{Item: s.item}, nil
}

func (s *stubAccounts) ListAndCount(
	_ context.Context,
	_ auth.Principal,
	_ accountservice.ListDTO,
) (accountservice.ListAndCountResp, error) {
	return accountservice.ListAndCountResp{Items: s.items, Pager: s.pager, Total: parityTotal}, nil
}

// TestHandler_GetAccount pins the read's primary path: the route's uuid
// reaches the service as the typed account id and the stored row comes back
// as the response's item. The 404 branch for an unknown id is covered by the
// typed-not-found tests over the sibling reads and the root package's pass.
func TestHandler_GetAccount(t *testing.T) {
	t.Parallel()

	accountID := uuid.MustParse("01993c3c-0000-7000-8000-000000000601")
	service := &stubAccounts{item: parityAccount(accountID)}
	handler := handlers.New(handlers.Dependencies{Accounts: service})

	answer, err := handler.GetAccount(t.Context(), oas.GetAccountParams{AccountID: accountID})
	require.NoError(t, err)

	got, ok := answer.(*oas.AccountResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Equal(t, ids.AccountID(accountID), service.asked,
		"the route's uuid did not reach the service as the typed account id")
	require.Equal(t, accountID, got.Item.AccountID)
	require.Equal(t, oas.AccountState("active"), got.Item.State)
}

// TestHandler_ListAccounts pins the collection's primary path: the page the
// service answered is the page the response carries, envelope included.
func TestHandler_ListAccounts(t *testing.T) {
	t.Parallel()

	service := &stubAccounts{
		items: []view.AccountView{parityAccount(uuid.Must(uuid.NewV7()))},
		pager: parityPager(t),
	}
	handler := handlers.New(handlers.Dependencies{Accounts: service})

	answer, err := handler.ListAccounts(t.Context(), oas.ListAccountsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListAccountsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Equal(t, int64(parityTotal), got.Pager.Total)
}

// An account this signer is being moved into is shown as the row holds it:
// provisioning at the key epoch of the session that brings it in, with the
// public key and address of the certificate the session starts from, which
// the session keeps, and no certificate of its own until the switch.
func TestAnAccountBeingMovedInIsProvisioning(t *testing.T) {
	t.Parallel()

	accountID := uuid.MustParse("01993c3c-0000-7000-8000-000000000602")
	moving := parityAccount(accountID)
	moving.State = "provisioning"
	moving.KeyEpoch = 3
	moving.Address = null.From("0x9f26238F0e11D91603d3c1a0A11aDB8a3Bd3b2f6")

	handler := handlers.New(handlers.Dependencies{Accounts: &stubAccounts{item: moving}})

	answer, err := handler.GetAccount(t.Context(), oas.GetAccountParams{AccountID: accountID})
	require.NoError(t, err)

	got, ok := answer.(*oas.AccountResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, oas.AccountState("provisioning"), got.Item.State)
	require.Equal(t, int64(3), got.Item.KeyEpoch)
	require.Equal(t, moving.PublicKey, got.Item.PublicKey)
	require.Equal(t, oas.NewOptString("0x9f26238F0e11D91603d3c1a0A11aDB8a3Bd3b2f6"), got.Item.Address)
	require.False(t, got.Item.CertificateHash.Set, "an account being moved in has no certificate of its own yet")
}
