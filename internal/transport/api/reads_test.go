package api_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakeaccount"
	"github.com/vilna-io/vks-signer/internal/view"
)

// A vault is addressed by its VaultID — the same identifier the hub's vault_id
// and the invitation routes carry — and is rendered as the roster and rule its
// manifest states, with the decision artifact published by hash only.
func TestGetVaultMapsTheVaultIDAndPublishesTheRoster(t *testing.T) {
	t.Parallel()

	vaultID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d1")
	value := fixtureVault(t, vaultID)
	vaults := &stubVaults{item: value}
	server, client := newServerAndClient(t, &deps{vaults: vaults})

	answer, err := client.GetVault(t.Context(), oas.GetVaultParams{VaultID: vaultID})
	require.NoError(t, err)

	got, ok := answer.(*oas.VaultResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Equal(t, ids.VaultID(vaultID), vaults.vaultID,
		"the resource vault_id must be mapped onto the domain VaultID")
	require.Equal(t, vaultID, got.Item.VaultID)
	require.Equal(t, oas.VaultStateInvited, got.Item.State)
	require.Equal(t, oas.Hash(value.VaultHash), got.Item.VaultHash)

	require.Len(t, got.Item.Participants, 2)
	require.Equal(t, value.Manifest.Participants[0].SignerID, got.Item.Participants[0].SignerID)
	require.True(t, got.Item.Participants[0].Required,
		"the rule's required signer is rendered as required")
	require.False(t, got.Item.Participants[1].Required,
		"an optional-only signer is not rendered as required")

	require.Equal(t, []uuid.UUID{value.Manifest.Participants[0].SignerID},
		got.Item.AccessRule.RequiredSignerIds)
	require.Equal(t, []uuid.UUID{value.Manifest.Participants[1].SignerID},
		got.Item.AccessRule.AdditionalSignerIds)
	require.Equal(t, int64(1), got.Item.AccessRule.ThresholdK)
	require.False(t, got.Item.DecidedAt.Set, "an invited vault has no decision time")

	raw := do(t, server, http.MethodGet, "/v1/vaults/"+vaultID.String(), "", "")
	requireNoStorageBytes(t, raw.body)
}

// An unknown id is the contract's 404 problem, not an empty item and not a
// 500: absence is an answer.
func TestGetVaultAnswersNotFoundForAnUnknownID(t *testing.T) {
	t.Parallel()

	_, client := newServerAndClient(t, &deps{vaults: &stubVaults{}})

	answer, err := client.GetVault(t.Context(),
		oas.GetVaultParams{VaultID: uuid.MustParse("01993c3c-0000-7000-8000-0000000000d2")})
	require.NoError(t, err)

	problem, ok := answer.(*oas.NotFoundProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusNotFound, problem.Status)
	require.Equal(t, "request.not_found", problem.Code)
}

// A list is the page the application resolved, in the order storage returned
// it, with the pager describing what was actually served.
func TestListVaultsReturnsTheResolvedPage(t *testing.T) {
	t.Parallel()

	first := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d3")
	second := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d4")

	pager, err := (vaultservice.Pagination{SortBy: "state", Limit: 2, Page: 2}).Build()
	require.NoError(t, err)

	vaults := &stubVaults{page: vaultservice.ListAndCountResp{
		Items: []view.VaultView{vaultViewOf(fixtureVault(t, first)), vaultViewOf(fixtureVault(t, second))},
		Pager: pager.ToPagerParams(), Total: 5,
	}}

	_, client := newServerAndClient(t, &deps{vaults: vaults})

	answer, err := client.ListVaults(t.Context(), oas.ListVaultsParams{
		Limit: oas.NewOptInt32(2),
		Page:  oas.NewOptInt32(2),
		Sort:  oas.NewOptVaultSort(oas.VaultSortState),
	})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListVaultsResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Len(t, got.Items, 2)
	require.Equal(t, first, got.Items[0].VaultID)
	require.Equal(t, second, got.Items[1].VaultID)
	require.Equal(t, int64(2), got.Pager.Limit)
	require.Equal(t, int64(2), got.Pager.Page)
	require.Equal(t, "state", got.Pager.OrderBy)
	require.False(t, got.Pager.Desc)
	require.Equal(t, int64(5), got.Pager.Total)
	require.Equal(t, int64(3), got.Pager.TotalPages)

	require.Equal(t, []vaultservice.ListDTO{{
		Pagination: vaultservice.Pagination{SortBy: "state", Limit: 2, Page: 2},
	}}, vaults.asked, "the query the client sent must reach the application unchanged")
}

// The contract's own defaults reach the application: a caller that names no
// page gets the collection's default order and size, not zero of everything.
func TestListVaultsAppliesTheContractDefaults(t *testing.T) {
	t.Parallel()

	pager, err := (vaultservice.Pagination{}).Build()
	require.NoError(t, err)

	vaults := &stubVaults{page: vaultservice.ListAndCountResp{Pager: pager.ToPagerParams(), Total: 0}}
	_, client := newServerAndClient(t, &deps{vaults: vaults})

	_, err = client.ListVaults(t.Context(), oas.ListVaultsParams{})
	require.NoError(t, err)

	require.Equal(t, []vaultservice.ListDTO{{
		Pagination: vaultservice.Pagination{SortBy: "-received_at", Limit: 30, Page: 1},
	}}, vaults.asked)
}

// A descending sort keeps its direction across the boundary: the "-" prefix is
// the contract's spelling and the application's alike.
func TestListVaultsCarriesTheDescendingDirection(t *testing.T) {
	t.Parallel()

	pager, err := (vaultservice.Pagination{SortBy: "-state"}).Build()
	require.NoError(t, err)

	vaults := &stubVaults{page: vaultservice.ListAndCountResp{Pager: pager.ToPagerParams(), Total: 0}}
	_, client := newServerAndClient(t, &deps{vaults: vaults})

	answer, err := client.ListVaults(t.Context(), oas.ListVaultsParams{
		Sort: oas.NewOptVaultSort(oas.VaultSortMinusState),
	})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListVaultsResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.True(t, got.Pager.Desc)
	require.Equal(t, "state", got.Pager.OrderBy)
	require.Equal(t, paging.SortField("-state"), vaults.asked[0].Pagination.SortBy)
}

// An account's id is its AccountID, and everything provisioning has not
// reached yet is absent rather than zero.
func TestGetAccountMapsTheAccountID(t *testing.T) {
	t.Parallel()

	accountID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000e1")
	accounts := &stubAccounts{item: fixtureAccount(t, accountID)}
	server, client := newServerAndClient(t, &deps{accounts: accounts})

	answer, err := client.GetAccount(t.Context(), oas.GetAccountParams{AccountID: accountID})
	require.NoError(t, err)

	got, ok := answer.(*oas.AccountResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Equal(t, ids.AccountID(accountID), accounts.accountID)
	require.Equal(t, accountID, got.Item.AccountID)
	require.Equal(t, oas.AccountStateActive, got.Item.State)
	require.Equal(t, "evm", string(got.Item.AddressFormat))
	require.Equal(t, "evm", string(got.Item.ChainFamily))
	require.Equal(t, "cb-mpc/ecdsa-mp-ac/v1", got.Item.Suite)
	require.Equal(t, int64(1), got.Item.KeyEpoch)
	require.Equal(t, []byte{0x02, 0xaa, 0xbb}, got.Item.PublicKey)
	require.Equal(t, "0x1111111111111111111111111111111111111111", got.Item.Address.Value)
	require.Equal(t, oas.Hash(fixtureCertificateHash), got.Item.CertificateHash.Value)
	require.False(t, got.Item.FailureCode.Set)

	raw := do(t, server, http.MethodGet, "/v1/accounts/"+accountID.String(), "", "")
	requireNoStorageBytes(t, raw.body)
}

// An account still provisioning answers with the axes it has and none it does
// not: format, family, suite and epoch 0 are set at adoption off the manifest,
// while no address, certificate or key exists yet.
func TestGetAccountLeavesUnprovisionedAxesAbsent(t *testing.T) {
	t.Parallel()

	// The factory's provisioning row is the shape this case is about: the
	// domain's own constructor has set format, family, suite and epoch 0,
	// and nothing past adoption exists yet. The account's own id drives the
	// route, so the round trip proves the read maps whatever row it is given.
	row := fakeaccount.Account()
	accountID := row.AccountID.UUID()
	accounts := &stubAccounts{item: row}
	_, client := newServerAndClient(t, &deps{accounts: accounts})

	answer, err := client.GetAccount(t.Context(), oas.GetAccountParams{AccountID: accountID})
	require.NoError(t, err)

	got, ok := answer.(*oas.AccountResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Equal(t, oas.AccountStateProvisioning, got.Item.State)
	require.Equal(t, "evm", string(got.Item.AddressFormat))
	require.Equal(t, "evm", string(got.Item.ChainFamily))
	require.Equal(t, protocol.SuiteCBMPCEcdsaMPACv1, protocol.Suite(got.Item.Suite))
	require.Zero(t, got.Item.KeyEpoch, "the epoch is 0 until the first DKG completes")
	require.Empty(t, got.Item.PublicKey)
	require.False(t, got.Item.Address.Set, "an absent axis must not be rendered as empty")
	require.False(t, got.Item.CertificateHash.Set)
}

func TestGetAccountAnswersNotFoundForAnUnknownID(t *testing.T) {
	t.Parallel()

	_, client := newServerAndClient(t, &deps{accounts: &stubAccounts{}})

	answer, err := client.GetAccount(t.Context(),
		oas.GetAccountParams{AccountID: uuid.MustParse("01993c3c-0000-7000-8000-0000000000e3")})
	require.NoError(t, err)

	problem, ok := answer.(*oas.NotFoundProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusNotFound, problem.Status)
}

func TestListAccountsReturnsTheResolvedPage(t *testing.T) {
	t.Parallel()

	accountID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000e4")

	pager, err := (accountservice.Pagination{}).Build()
	require.NoError(t, err)

	accounts := &stubAccounts{page: accountservice.ListAndCountResp{
		Items: []view.AccountView{view.ToAccountView(fixtureAccount(t, accountID))},
		Pager: pager.ToPagerParams(), Total: 1,
	}}
	_, client := newServerAndClient(t, &deps{accounts: accounts})

	answer, err := client.ListAccounts(t.Context(), oas.ListAccountsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListAccountsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Equal(t, accountID, got.Items[0].AccountID)
	require.Equal(t, int64(1), got.Pager.Total)
	require.Equal(t, []accountservice.ListDTO{{
		Pagination: accountservice.Pagination{SortBy: "-created_at", Limit: 30, Page: 1},
	}}, accounts.asked)
}

// A transaction's id is the protocol IntentID, and the intent as the manager
// reads it is the description lines the signer derived — the raw intent stays
// in storage behind its hash.
func TestGetTransactionPublishesTheTypedViewAndNotTheIntent(t *testing.T) {
	t.Parallel()

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000f1")
	transactions := &stubTransactions{item: fixtureTransaction(t, transactionID)}
	server, client := newServerAndClient(t, &deps{transactions: transactions})

	answer, err := client.GetTransaction(t.Context(),
		oas.GetTransactionParams{TransactionID: transactionID})
	require.NoError(t, err)

	got, ok := answer.(*oas.TransactionResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Equal(t, ids.IntentID(transactionID), transactions.intentID)
	require.Equal(t, transactionID, got.Item.TransactionID)
	require.Equal(t, "transfer", got.Item.Kind)
	require.Equal(t, "eip155:11155111", got.Item.ChainGid)

	// The stored body reaches the client as the contract's own union member,
	// decoded here rather than rendered by this process: the transaction
	// view is a discriminated union, and what proves the discriminator was
	// read is that the EVM arm is the one that carries the action.
	require.False(t, got.Item.View.IsNull(), "a viewed intent answered a null view")
	require.True(t, got.Item.View.Value.IsEVMTransactionView(),
		"the stored view did not decode as this contract's evm member")
	require.Equal(t, oas.EVMTransactionViewFamilyEvm, got.Item.View.Value.EVMTransactionView.Family)
	require.Equal(t, oas.EVMTransferViewEVMActionView, got.Item.View.Value.EVMTransactionView.Action.Type)
	require.Equal(t, "0x1111111111111111111111111111111111111111",
		got.Item.View.Value.EVMTransactionView.Action.EVMTransferView.Event.To)

	require.Equal(t, oas.ResultFormTransaction, got.Item.ResultForm.Value)
	require.Equal(t, []string{"0x" + hex.EncodeToString(fixtureDigest)}, got.Item.Digests,
		"the digests are not the contract's 0x-and-lowercase-hex form")
	require.Equal(t, oas.Hash(fixtureIntentHash), got.Item.IntentHash)
	require.Equal(t, oas.TransactionStatePendingDecision, got.Item.State)
	require.False(t, got.Item.Decision.Set)
	require.False(t, got.Item.SigningAttemptID.Set)

	raw := do(t, server, http.MethodGet, "/v1/transactions/"+transactionID.String(), "", "")
	requireNoStorageBytes(t, raw.body)
}

func TestGetTransactionAnswersNotFoundForAnUnknownID(t *testing.T) {
	t.Parallel()

	_, client := newServerAndClient(t, &deps{transactions: &stubTransactions{}})

	answer, err := client.GetTransaction(t.Context(),
		oas.GetTransactionParams{TransactionID: uuid.MustParse("01993c3c-0000-7000-8000-0000000000f2")})
	require.NoError(t, err)

	problem, ok := answer.(*oas.NotFoundProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusNotFound, problem.Status)
}

func TestListTransactionsReturnsTheResolvedPage(t *testing.T) {
	t.Parallel()

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000f3")

	pager, err := (transactionservice.Pagination{}).Build()
	require.NoError(t, err)

	transactions := &stubTransactions{page: transactionservice.ListAndCountResp{
		Items: []view.TransactionView{view.ToTransactionView(fixtureTransaction(t, transactionID))},
		Pager: pager.ToPagerParams(), Total: 1,
	}}
	_, client := newServerAndClient(t, &deps{transactions: transactions})

	answer, err := client.ListTransactions(t.Context(), oas.ListTransactionsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListTransactionsResponse)
	require.True(t, ok, "unexpected response %T", answer)
	require.Len(t, got.Items, 1)
	require.Equal(t, transactionID, got.Items[0].TransactionID)
	require.Equal(t, []transactionservice.ListDTO{
		{Pagination: transactionservice.Pagination{SortBy: "-received_at", Limit: 30, Page: 1}},
	}, transactions.asked)
}

// An intent refused at ingress is a 200 with a null view, and it is asserted
// through the whole stack — the live server, the generated client, and the
// client's own response validation — because that is where it was a 500.
//
// The row is built as the ANNOUNCE PATH builds it: a domain transaction with
// the zero StoredView, exactly what recordRefusal inserts before the family is
// ever asked. Projecting a hand-made view.View
// would prove the encoder and skip the two layers between it and storage.
func TestGetTransactionOfARefusedIntentAnswersANullView(t *testing.T) {
	t.Parallel()

	transactionID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000f7")
	transactions := &stubTransactions{item: refusedFixtureTransaction(t, transactionID)}
	_, client := newServerAndClient(t, &deps{transactions: transactions})

	answer, err := client.GetTransaction(t.Context(),
		oas.GetTransactionParams{TransactionID: transactionID})
	require.NoError(t, err, "a refused intent could not be read at all")

	got, ok := answer.(*oas.TransactionResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.True(t, got.Item.View.IsNull(), "a refused intent answered a view")
	require.True(t, got.Item.ResultForm.IsNull(), "a refused intent answered a result form")
	require.Empty(t, got.Item.Digests)
	require.Equal(t, oas.TransactionStateFailed, got.Item.State)
	require.Equal(t, "INTENT_INVALID", got.Item.FailureCode.Value)
}

// And the collection: one refused row among viewed ones is a 200 with every
// row in it. Before the fix the first unreadable body aborted the whole page,
// so a single refusal made this route a 500 for rows that were perfectly
// readable — which is the half of the Critical a per-row test cannot show.
func TestListTransactionsRendersAPageThatCarriesARefusedIntent(t *testing.T) {
	t.Parallel()

	viewedID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000f8")
	refusedID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000f9")

	pager, err := (transactionservice.Pagination{}).Build()
	require.NoError(t, err)

	transactions := &stubTransactions{page: transactionservice.ListAndCountResp{
		Items: []view.TransactionView{
			view.ToTransactionView(fixtureTransaction(t, viewedID)),
			view.ToTransactionView(refusedFixtureTransaction(t, refusedID)),
		},
		Pager: pager.ToPagerParams(), Total: 2,
	}}
	_, client := newServerAndClient(t, &deps{transactions: transactions})

	answer, err := client.ListTransactions(t.Context(), oas.ListTransactionsParams{})
	require.NoError(t, err, "one refused row cost the whole page")

	got, ok := answer.(*oas.ListTransactionsResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Len(t, got.Items, 2, "a refused row was dropped from the page")
	require.Equal(t, viewedID, got.Items[0].TransactionID)
	require.False(t, got.Items[0].View.IsNull(), "the viewed row lost its view")
	require.Equal(t, refusedID, got.Items[1].TransactionID)
	require.True(t, got.Items[1].View.IsNull(), "the refused row answered a view")
}

// refusedFixtureTransaction is the row recordRefusal stores: inserted with the
// zero view, then moved terminal under the code that names why. Nothing sets
// View, and that absence is the fixture's whole point.
func refusedFixtureTransaction(t *testing.T, transactionID uuid.UUID) *transactiondomain.Transaction {
	t.Helper()

	value := fixtureTransaction(t, transactionID)
	value.View = transactiondomain.StoredView{}
	value.State = transactiondomain.StateFailed

	code := transactiondomain.ReasonIntentInvalid
	value.FailureCode = null.From(code)

	return value
}

// The audit list publishes the chain's hashes and the vault and account axes
// the event names; the canonical bytes it signed and the signature over them
// stay in storage.
func TestListAuditEventsPublishesHashesAndNotTheSignedBytes(t *testing.T) {
	t.Parallel()

	eventID := uuid.MustParse("01993c3c-0000-7000-8000-000000000101")

	pager, err := (auditservice.Pagination{}).Build()
	require.NoError(t, err)

	events := &stubAuditEvents{page: auditservice.ListAndCountResp{
		Items: []view.AuditEventView{view.ToAuditEventView(fixtureAuditEvent(t, eventID))},
		Pager: pager.ToPagerParams(), Total: 1,
	}}
	server, client := newServerAndClient(t, &deps{auditEvents: events})

	answer, err := client.ListAuditEvents(t.Context(), oas.ListAuditEventsParams{})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListAuditEventsResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Len(t, got.Items, 1)
	require.Equal(t, eventID, got.Items[0].AuditEventID)
	require.Equal(t, "hub_paired", got.Items[0].EventType)
	require.Equal(t, oas.Hash(fixtureCanonicalHash), got.Items[0].CanonicalHash)
	require.False(t, got.Items[0].PreviousEventHash.Set, "the chain head has no predecessor")
	require.False(t, got.Items[0].VaultID.Set, "an event about no vault must not name one")
	require.Equal(t, []auditservice.ListDTO{{
		Pagination: auditservice.Pagination{SortBy: "-created_at", Limit: 30, Page: 1},
	}}, events.asked)

	raw := do(t, server, http.MethodGet, "/v1/audit-events", "", "")
	requireNoStorageBytes(t, raw.body)
}

// A storage failure behind any read is a problem response that names its class
// and repeats nothing of the cause — an unwrapped cause is where a DSN lands
// in a response body.
func TestEveryReadFailsClosedWithoutItsCauseChain(t *testing.T) {
	t.Parallel()

	const marker = "postgres://vks_signer_api:secret@127.0.0.1/vks_signer"

	failure := errors.New("reading " + marker)

	cases := map[string]struct {
		path         string
		dependencies *deps
	}{
		"the vault list": {
			path: "/v1/vaults", dependencies: &deps{vaults: &stubVaults{err: failure}},
		},
		"one vault": {
			path:         "/v1/vaults/01993c3c-0000-7000-8000-000000000201",
			dependencies: &deps{vaults: &stubVaults{err: failure}},
		},
		"the account list": {
			path: "/v1/accounts", dependencies: &deps{accounts: &stubAccounts{err: failure}},
		},
		"one account": {
			path:         "/v1/accounts/01993c3c-0000-7000-8000-000000000202",
			dependencies: &deps{accounts: &stubAccounts{err: failure}},
		},
		"the transaction list": {
			path: "/v1/transactions", dependencies: &deps{transactions: &stubTransactions{err: failure}},
		},
		"one transaction": {
			path:         "/v1/transactions/01993c3c-0000-7000-8000-000000000203",
			dependencies: &deps{transactions: &stubTransactions{err: failure}},
		},
		"the audit list": {
			path: "/v1/audit-events", dependencies: &deps{auditEvents: &stubAuditEvents{err: failure}},
		},
	}

	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := newTestServer(t, testCase.dependencies)

			got := do(t, server, http.MethodGet, testCase.path, "", "")

			require.Equal(t, http.StatusInternalServerError, got.status)
			require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
			require.NotContains(t, got.body, marker)
		})
	}
}

// A pagination the generated decoder refuses is a 400, not a 500: the caller
// asked for something the collection does not order by.
func TestAnUnorderableSortIsARefusalRatherThanAFailure(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &deps{})

	got := do(t, server, http.MethodGet, "/v1/vaults?sort=nonsense", "", "")

	require.Equal(t, http.StatusBadRequest, got.status)
	require.Contains(t, got.header.Get("Content-Type"), "application/problem+json")
}

// The invitation list is its own collection of both kinds, and the shown
// states it is filtered by cross to the application as the manager sent
// them: the page and the total both describe the filtered rows.
func TestListInvitationsCarriesTheShownStatesAndTheirOwnTotal(t *testing.T) {
	t.Parallel()

	invited := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d5")

	pager, err := (vaultservice.Pagination{Limit: 30, Page: 1}).Build()
	require.NoError(t, err)

	vaults := &stubVaults{invitations: vaultservice.ListInvitationsResp{
		Items: []view.InvitationView{invitationViewOf(fixtureVault(t, invited))},
		Pager: pager.ToPagerParams(), Total: 1,
	}}
	server, client := newServerAndClient(t, &deps{vaults: vaults})

	answer, err := client.ListInvitations(t.Context(), oas.ListInvitationsParams{
		State: []oas.InvitationStatesItem{oas.InvitationStatesItemPending, oas.InvitationStatesItemFinal},
	})
	require.NoError(t, err)

	got, ok := answer.(*oas.ListInvitationsResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Len(t, got.Items, 1)
	require.Equal(t, invited, got.Items[0].InvitationID)
	require.Equal(t, "vault", got.Items[0].Kind)
	require.Equal(t, oas.InvitationState("pending"), got.Items[0].State)
	require.Equal(t, int64(1), got.Pager.Total)

	require.Equal(t, []vaultservice.ListDTO{{
		Filter:     vaultservice.Filter{States: []string{"pending", "final"}},
		Pagination: vaultservice.Pagination{SortBy: "-received_at", Limit: 30, Page: 1},
	}}, vaults.invitationsAsked, "the invitation list changed the query the manager sent")
	require.Empty(t, vaults.asked, "the invitation list is not the vault list")

	for _, path := range []string{
		"/v1/invitations?state=", "/v1/invitations?state=invited", "/v1/invitations?sort=state",
	} {
		refused := do(t, server, http.MethodGet, path, "", "")
		require.Equal(t, http.StatusBadRequest, refused.status, path)
	}

	require.Len(t, vaults.invitationsAsked, 1, "a refused query reaches no application service")
}

// An invitation to a first version is addressed by the vault's own id, and
// is shown in whatever state it is: a decided invitation is still one the
// managers read.
func TestGetInvitationMapsTheIDAndShowsADecidedInvitation(t *testing.T) {
	t.Parallel()

	invitationID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000d7")
	value := fixtureVault(t, invitationID)
	value.State = vault.StateRejected
	vaults := &stubVaults{item: value}
	_, client := newServerAndClient(t, &deps{vaults: vaults})

	answer, err := client.GetInvitation(t.Context(),
		oas.GetInvitationParams{InvitationID: invitationID})
	require.NoError(t, err)

	got, ok := answer.(*oas.InvitationResponse)
	require.True(t, ok, "unexpected response %T", answer)

	require.Equal(t, ids.InvitationID(invitationID), vaults.invitationID,
		"the route's invitation_id must reach the application as the invitation id")
	require.Equal(t, invitationID, got.Item.InvitationID)
	require.Equal(t, invitationID, got.Item.VaultID)
	require.Equal(t, oas.InvitationState("rejected"), got.Item.State)
	require.Equal(t, "vault", got.Item.Kind)
	require.Equal(t, int64(0), got.Item.Sequence)
}

// An id no invitation carries is the invitation's own 404, not an empty
// item and not a 500.
func TestGetInvitationAnswersNotFoundUnderTheInvitationCode(t *testing.T) {
	t.Parallel()

	_, client := newServerAndClient(t, &deps{vaults: &stubVaults{}})

	answer, err := client.GetInvitation(t.Context(),
		oas.GetInvitationParams{InvitationID: uuid.MustParse("01993c3c-0000-7000-8000-0000000000d8")})
	require.NoError(t, err)

	problem, ok := answer.(*oas.NotFoundProblem)
	require.True(t, ok, "unexpected response %T", answer)
	require.Equal(t, http.StatusNotFound, problem.Status)
	require.Equal(t, "invitation.not_found", problem.Code)
}

// An id of the wrong shape is refused by the transport before any
// application service runs: a 400, never a 500.
func TestAnInvitationIDOfTheWrongShapeIsRefusedBeforeTheService(t *testing.T) {
	t.Parallel()

	vaults := &stubVaults{}
	server := newTestServer(t, &deps{vaults: vaults})

	for _, path := range []string{"/v1/invitations/not-a-uuid", "/v1/invitations/1234/actions/accept"} {
		method := http.MethodGet
		if strings.HasSuffix(path, "accept") {
			method = http.MethodPost
		}

		got := do(t, server, method, path, "", "")
		require.Equal(t, http.StatusBadRequest, got.status, path)
	}

	require.Equal(t, ids.InvitationID{}, vaults.invitationID)
	require.Empty(t, vaults.accepted)
}

// A page of the invitation list carries, for every line, how many accounts
// would lose signing and not which: its size does not grow with a vault's
// accounts. Reading one invitation carries the ids with a matching count, the
// list accepting it confirms. A read that fails answers a server error for
// either, never a zero.
func TestTheListCountsTheAccountsAtRiskAndOneInvitationNamesThem(t *testing.T) {
	t.Parallel()

	atRisk := []uuid.UUID{
		uuid.MustParse("01993c3c-0000-7000-8000-0000000000e7"),
		uuid.MustParse("01993c3c-0000-7000-8000-0000000000e8"),
	}
	line := func(seed byte) view.InvitationView {
		return view.InvitationView{
			InvitationID: uuid.Must(uuid.NewV7()), Kind: "replacement",
			VaultID: uuid.MustParse("01993c3c-0000-7000-8000-0000000000e9"), Sequence: 1,
			VaultHash: "sha256:" + strings.Repeat(string("0123456789abcdef"[seed%16]), 64),
			State:     "pending", AccountsLosingSigning: atRisk, AccountsLosingRestorability: []uuid.UUID{},
			AccountsAtRiskHash: "sha256:" + strings.Repeat("7a", 32),
		}
	}

	pager, err := (vaultservice.Pagination{Limit: 30, Page: 1}).Build()
	require.NoError(t, err)

	single := line(3)
	vaults := &stubVaults{
		invitations: vaultservice.ListInvitationsResp{
			Items: []view.InvitationView{line(1), line(2), single}, Pager: pager.ToPagerParams(), Total: 3,
		},
		invitation: &single,
	}
	server := newTestServer(t, &deps{vaults: vaults})

	page := do(t, server, http.MethodGet, "/v1/invitations", "", "")
	require.Equal(t, http.StatusOK, page.status)

	var listed struct {
		Items []map[string]any `json:"items"`
	}

	require.NoError(t, json.Unmarshal([]byte(page.body), &listed))
	require.Len(t, listed.Items, 3)

	for _, item := range listed.Items {
		_, named := item["accounts_losing_signing"]
		require.False(t, named, "a line of the list names the accounts at risk")
		require.InDelta(t, 2, item["accounts_losing_signing_count"], 0)
	}

	one := do(t, server, http.MethodGet, "/v1/invitations/"+single.InvitationID.String(), "", "")
	require.Equal(t, http.StatusOK, one.status)

	var read accountsAtRiskWire

	require.NoError(t, json.Unmarshal([]byte(one.body), &read))
	require.Equal(t, atRisk, read.Item.IDs)
	require.Equal(t, len(read.Item.IDs), read.Item.Count)

	failing := newTestServer(t, &deps{vaults: &stubVaults{err: errors.New("the accounts could not be read")}})

	for _, path := range []string{"/v1/invitations", "/v1/invitations/" + single.InvitationID.String()} {
		refused := do(t, failing, http.MethodGet, path, "", "")
		require.Equal(t, http.StatusInternalServerError, refused.status, path)
		require.NotContains(t, refused.body, "accounts_losing_signing", path)
	}
}

// accountsAtRiskWire is one invitation's accounts at risk as the wire carries
// them.
type accountsAtRiskWire struct {
	Item accountsAtRiskItem `json:"item"`
}

type accountsAtRiskItem struct {
	Count int         `json:"accounts_losing_signing_count"`
	IDs   []uuid.UUID `json:"accounts_losing_signing"`
}

// ── helpers ───────────────────────────────────────────────────────────────

// fixtureViewBody and fixtureDigest are the stored view every transaction
// fixture in this file carries: an EVM transfer body in the shape the signer
// contract declares, and one digest the response must publish as hex.
//
// The digest is 32 bytes because the contract says so: `digests` items are
// pinned to ^0x[0-9a-f]{64}$, so a shorter fixture is refused by the
// generated client before any assertion in this file runs.
const fixtureViewBody = `{"family":"evm","action":{"kind":"transfer","chain_id":"11155111",` +
	`"payment":{"mode":"self","nonce":"3","gas_limit":"21000",` +
	`"max_fee_per_gas":"30000000000","max_priority_fee_per_gas":"1000000000"},` +
	`"event":{"to":"0x1111111111111111111111111111111111111111","value":"10000000000000000"},` +
	`"built":null}}`

//nolint:gochecknoglobals // a fixture value shared by the transaction reads in this file.
var fixtureDigest = []byte{
	0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
	0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
	0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
	0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
}

func fixtureTransaction(
	t *testing.T, transactionID uuid.UUID,
) *transactiondomain.Transaction {
	t.Helper()

	accountID := uuid.MustParse("01993c3c-0000-7000-8000-0000000000c4")

	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(transactionID),
		AccountID:   ids.AccountID(accountID),
		Kind:        evm.ActionTransfer.Kind(),
		ChainGID:    "eip155:11155111",
		State:       transactiondomain.StatePendingDecision,
		IntentBytes: []byte("INTENT-BYTES-MUST-NOT-REACH-A-RESPONSE"),
		IntentHash:  fixtureIntentHash,
		View: transactiondomain.StoredView{
			Kind:    evm.ActionTransfer.Kind(),
			Form:    chain.FormTransaction,
			Digests: [][]byte{fixtureDigest},
			Body:    []byte(fixtureViewBody),
		},
		ReceivedAt: time.Unix(1_700_000_100, 0).UTC(),
		ExpiresAt:  time.Unix(1_700_000_400, 0).UTC(),
		CreatedAt:  time.Unix(1_700_000_100, 0).UTC(),
		UpdatedAt:  time.Unix(1_700_000_100, 0).UTC(),
	}
}

// requireNoStorageBytes fails if a response body carries any of the stored
// values the contract publishes only as hashes. The fixtures spell them as
// recognizable markers so a leak is unmistakable in the failure message.
func requireNoStorageBytes(t *testing.T, body string) {
	t.Helper()

	for _, marker := range []string{
		"DECISION-ARTIFACT-BYTES-MUST-NOT-REACH-A-RESPONSE",
		"INTENT-BYTES-MUST-NOT-REACH-A-RESPONSE",
		"CANONICAL-AUDIT-BYTES-MUST-NOT-REACH-A-RESPONSE",
		"AUDIT-SIGNATURE-MUST-NOT-REACH-A-RESPONSE",
	} {
		require.NotContains(t, body, marker, "a response carried bytes the contract does not expose")
		require.NotContains(t, body, base64Of(marker),
			"a response carried base64 of bytes the contract does not expose")
	}
}

func base64Of(value string) string {
	return base64.StdEncoding.EncodeToString([]byte(value))
}

func TestCollectionStateQueryDecodesRepeatedValuesAndRejectsInvalidOnes(t *testing.T) {
	t.Parallel()
	vaults := &stubVaults{statePage: vaultservice.ListAndCountResp{Pager: emptyPager[vault.OrderBy](t, "received_at")}}
	transactions := &stubTransactions{page: transactionservice.ListAndCountResp{
		Pager: emptyPager[transactiondomain.OrderBy](t, "received_at"),
	}}
	server, _ := newServerAndClient(t, &deps{vaults: vaults, transactions: transactions})
	for _, query := range []string{"?state=invited&state=expired", "?state=invited&state=invited"} {
		answer := do(t, server, http.MethodGet, "/v1/vaults"+query, "", "")
		require.Equal(t, http.StatusOK, answer.status)
	}
	require.Equal(t, []string{"invited", "expired"}, vaults.asked[0].Filter.States)
	require.Equal(t, []string{"invited", "invited"}, vaults.asked[1].Filter.States)
	answer := do(
		t,
		server,
		http.MethodGet,
		"/v1/transactions?state=pending_decision&state=participation_completed",
		"",
		"",
	)
	require.Equal(t, http.StatusOK, answer.status)
	require.Equal(t, []string{"pending_decision", "participation_completed"}, transactions.asked[0].Filter.States)
	for _, path := range []string{"/v1/vaults?state=", "/v1/vaults?state=unknown", "/v1/transactions?state=", "/v1/transactions?state=unknown"} {
		answer = do(t, server, http.MethodGet, path, "", "")
		require.Equal(t, http.StatusBadRequest, answer.status, path)
	}
	require.Len(t, vaults.asked, 2)
	require.Len(t, transactions.asked, 1)
}

// The envelope's page count on the wire: the application's resolved limit
// decides it, an empty collection is page 1 of 1, and a clamped limit is the
// one the count divides by.
func TestListVaultsPageCountOnTheWire(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		pager    paging.PagerParams
		limit    int64
		total    int64
		pages    int64
		wantSort string
	}{
		{"empty collection", emptyPager[vault.OrderBy](t, "received_at"), 30, 0, 1, "received_at"},
		{"clamped limit", clampedVaultPager(t), 100, 250, 3, "expires_at"},
		{"exact multiple", emptyPager[vault.OrderBy](t, "received_at"), 30, 60, 2, "received_at"},
	}
	for _, scenario := range cases {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()

			_, client := newServerAndClient(t, &deps{vaults: &stubVaults{page: vaultservice.ListAndCountResp{
				Items: []view.VaultView{}, Pager: scenario.pager, Total: int(scenario.total),
			}}})
			answer, err := client.ListVaults(t.Context(), oas.ListVaultsParams{})
			require.NoError(t, err)
			got, ok := answer.(*oas.ListVaultsResponse)
			require.True(t, ok, "unexpected response %T", answer)
			require.Equal(t, scenario.limit, got.Pager.Limit)
			require.Equal(t, scenario.total, got.Pager.Total)
			require.Equal(t, scenario.pages, got.Pager.TotalPages)
			require.Equal(t, scenario.wantSort, got.Pager.OrderBy)
		})
	}
}

func clampedVaultPager(t *testing.T) paging.PagerParams {
	t.Helper()

	pager, err := paging.Rules[vault.OrderBy]{
		MaxLimit: 100, DefaultLimit: 30, DefaultOrder: vault.OrderByReceivedAt,
		AllowedOrder: vault.OrderByValues(),
	}.MustValid().New(1000, 2, "expires_at", true)
	require.NoError(t, err)

	return pager.ToPagerParams()
}
