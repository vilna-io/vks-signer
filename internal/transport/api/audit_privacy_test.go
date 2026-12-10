package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	transportapi "github.com/vilna-io/vks-signer/internal/transport/api"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/transport/api/middleware"
	"github.com/vilna-io/vks-signer/internal/view"
)

func TestAuditActorUnionSerializesHumanSystemAndHistoricalMetadata(t *testing.T) {
	t.Parallel()
	userID := uuid.MustParse("01993c3c-0000-7000-8000-000000000a01")
	const loginSnapshot = "owner-at-first-decision"
	values := make([]view.AuditEventView, 0, 3)
	for _, kind := range []audit.ActorKind{audit.ActorKindHuman, audit.ActorKindSystem, audit.ActorKindHistoricalUnknown} {
		event := fixtureAuditEvent(t, uuid.New())
		event.ActorKind = kind
		if kind == audit.ActorKindHuman {
			event.Actor = &audit.Actor{UserID: ids.UserID(userID), LoginSnapshot: loginSnapshot}
		}
		values = append(values, view.ToAuditEventView(event))
	}
	server, client := newServerAndClient(
		t,
		&deps{
			auditEvents: &stubAuditEvents{
				page: auditservice.ListAndCountResp{
					Items: values,
					Pager: emptyPager[audit.OrderBy](t, "-created_at"), Total: 3,
				},
			},
		},
	)
	response, err := client.ListAuditEvents(t.Context(), oas.ListAuditEventsParams{})
	require.NoError(t, err)
	generated, ok := response.(*oas.ListAuditEventsResponse)
	require.True(t, ok)
	require.Len(t, generated.Items, 3)
	require.Equal(t, oas.HumanAuditActorAuditActor, generated.Items[0].Actor.Type)
	require.Equal(t, userID, generated.Items[0].Actor.HumanAuditActor.UserID)
	require.Equal(t, oas.Login(loginSnapshot), generated.Items[0].Actor.HumanAuditActor.LoginSnapshot)
	require.Equal(t, oas.SystemAuditActorAuditActor, generated.Items[1].Actor.Type)
	require.Equal(t, oas.HistoricalUnknownAuditActorAuditActor, generated.Items[2].Actor.Type)
	raw := do(t, server, http.MethodGet, "/v1/audit-events", "", "")
	require.Equal(t, http.StatusOK, raw.status)
	var wire auditActorWireResponse
	require.NoError(t, json.Unmarshal([]byte(raw.body), &wire))
	require.Len(t, wire.Items, 3)
	require.Equal(
		t,
		map[string]any{"kind": "human", "user_id": userID.String(), "login_snapshot": loginSnapshot},
		wire.Items[0].Actor,
	)
	require.Equal(t, map[string]any{"kind": "system"}, wire.Items[1].Actor)
	require.Equal(t, map[string]any{"kind": "historical_unknown"}, wire.Items[2].Actor)
}

type auditActorWireResponse struct {
	Items []auditActorWireItem `json:"items"`
}
type auditActorWireItem struct {
	Actor map[string]any `json:"actor"`
}

func TestOperatorBusinessResponsesOmitActorPersonalMetadata(t *testing.T) {
	t.Parallel()
	vaultID, accountID, transactionID := uuid.New(), uuid.New(), uuid.New()
	vaultRow := fixtureVault(t, vaultID)
	accountRow := fixtureAccount(t, accountID)
	transactionRow := fixtureTransaction(t, transactionID)
	dependencies := &deps{
		vaults: &stubVaults{
			item: vaultRow,
			page: vaultservice.ListAndCountResp{
				Items: []view.VaultView{view.ToVaultView(vaultRow)},
				Pager: emptyPager[vault.OrderBy](t, "-received_at"), Total: 1,
			},
		},
		accounts: &stubAccounts{
			item: accountRow,
			page: accountservice.ListAndCountResp{
				Items: []view.AccountView{view.ToAccountView(accountRow)},
				Pager: emptyPager[account.OrderBy](t, "-created_at"), Total: 1,
			},
		},
		transactions: &stubTransactions{
			item:    transactionRow,
			decided: decidedTransaction(t, transactionID, transactiondomain.DecisionApproved),
			page: transactionservice.ListAndCountResp{
				Items: []view.TransactionView{view.ToTransactionView(transactionRow)},
				Pager: emptyPager[transactiondomain.OrderBy](t, "-received_at"), Total: 1,
			},
		},
	}
	server := newOperatorPrivacyServer(t, dependencies)
	for _, operation := range []struct{ method, path string }{
		{http.MethodGet, "/v1/vaults"}, {http.MethodGet, "/v1/vaults/" + vaultID.String()},
		{http.MethodGet, "/v1/accounts"}, {http.MethodGet, "/v1/accounts/" + accountID.String()},
		{http.MethodGet, "/v1/transactions"}, {http.MethodGet, "/v1/transactions/" + transactionID.String()},
		{http.MethodPost, "/v1/transactions/" + transactionID.String() + "/actions/approve"},
		{http.MethodPost, "/v1/transactions/" + transactionID.String() + "/actions/reject"},
	} {
		raw := do(t, server, operation.method, operation.path, "", "")
		require.Equal(t, http.StatusOK, raw.status, operation.path)
		var wire any
		require.NoError(t, json.Unmarshal([]byte(raw.body), &wire))
		requireNoActorMetadata(t, wire)
	}
}

// This authenticator is restricted to the transport fixture. Real application
// authorization/role denial is covered by the full-Wire PostgreSQL HTTP matrix.
type wireOperatorAuth struct {
	handlers.AuthService

	principal auth.Principal
}

func (a wireOperatorAuth) Authenticate(_ context.Context, token string, _ bool) (auth.Principal, error) {
	if token != "boundary-fixture" {
		return auth.Principal{}, auth.ErrUnauthorized
	}

	return a.principal, nil
}
func newOperatorPrivacyServer(t *testing.T, dependencies *deps) *httptest.Server {
	t.Helper()
	now := time.Now()
	user := auth.User{
		ID:                 ids.UserID(uuid.New()),
		Login:              "privacy-operator",
		Role:               auth.RoleOperator,
		State:              auth.UserStateActive,
		CredentialsVersion: 1,
	}
	session := auth.Session{
		ID:                 ids.SessionID(uuid.New()),
		UserID:             user.ID,
		State:              auth.SessionStateAuthenticated,
		CredentialsVersion: 1,
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Hour),
		IdleExpiresAt:      now.Add(time.Minute),
	}
	principal, err := auth.NewPrincipal(session, user)
	require.NoError(t, err)
	completed := dependencies.complete(t)
	completed.Auth = wireOperatorAuth{principal: principal}
	handler, err := transportapi.NewHandler(
		handlers.New(completed),
		middleware.RequestTimeout(testRequestTimeout),
		middleware.MaxInFlight(testMaxInFlight),
		tracenoop.NewTracerProvider(),
		metricnoop.NewMeterProvider(),
		middleware.AllowedOrigins{"https://signer.example"},
	)
	require.NoError(t, err)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	return server
}
func requireNoActorMetadata(t *testing.T, value any) {
	t.Helper()
	switch decoded := value.(type) {
	case map[string]any:
		for key, nested := range decoded {
			require.NotContains(
				t,
				[]string{
					"actor",
					"actor_kind",
					"actor_user_id",
					"actor_login_snapshot",
					"user_id",
					"login_snapshot",
					"login",
				},
				key,
				"personal metadata in shared response",
			)
			requireNoActorMetadata(t, nested)
		}
	case []any:
		for _, nested := range decoded {
			requireNoActorMetadata(t, nested)
		}
	default:
	}
}
