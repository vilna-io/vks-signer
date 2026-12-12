package handlers_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	sourceservice "github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	contextservice "github.com/vilna-io/vks-signer/internal/app/transactioncontextservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
)

const handlerBitcoinChain = "bip122:000000000019d6689c085ae165831e93"

// rpcHandlerStorage is a local persistence/crypto seam, not a substitute for the
// use cases: these tests run production authorization, source and context services.
// Native PostgreSQL/custody/protocol behavior has separate owner suites.
type rpcHandlerStorage struct {
	t            *testing.T
	active       bool
	sources      map[string]rpcsource.Source
	config       rpcsource.Config
	events       []audit.EventType
	transaction  *transactiondomain.Transaction
	observations []tc.Result
	networkCalls int
}

func (f *rpcHandlerStorage) Do(ctx context.Context, fn func(context.Context) error) error {
	f.active = true
	defer func() { f.active = false }()

	return fn(ctx)
}
func (f *rpcHandlerStorage) List(context.Context) ([]rpcsource.Metadata, error) {
	items := make([]rpcsource.Metadata, 0, len(f.sources))
	for _, source := range f.sources {
		items = append(items, source.Metadata)
	}

	return items, nil
}
func (f *rpcHandlerStorage) Get(_ context.Context, chain string) (rpcsource.Source, bool, error) {
	source, configured := f.sources[chain]

	return source, configured, nil
}
func (f *rpcHandlerStorage) Replace(_ context.Context, source rpcsource.Source) error {
	f.sources[source.ChainGID] = source

	return nil
}
func (f *rpcHandlerStorage) Delete(_ context.Context, chain string) error {
	delete(f.sources, chain)

	return nil
}

func (f *rpcHandlerStorage) SealRPCSource(
	_ context.Context,
	_ rpcsource.Binding,
	config rpcsource.Config,
) ([]byte, error) {
	f.config = config.Clone()

	return []byte{1}, nil
}
func (f *rpcHandlerStorage) OpenRPCSource(context.Context, rpcsource.Binding, []byte) (rpcsource.Config, error) {
	return f.config.Clone(), nil
}

func (f *rpcHandlerStorage) AppendWithActor(
	_ context.Context,
	_ audit.Subject,
	event audit.EventType,
	payload string,
	_ time.Time,
	_ audit.Actor,
) (*audit.Event, error) {
	require.True(f.t, f.active, "management audit must share the mutation transaction")
	require.Empty(f.t, payload, "write-only configuration must not enter audit")
	f.events = append(f.events, event)

	return &audit.Event{}, nil
}

func (f *rpcHandlerStorage) GetByIntentID(
	_ context.Context,
	id ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	var found *transactiondomain.Transaction
	if f.transaction != nil && f.transaction.IntentID == id {
		found = f.transaction
	}

	return found, found != nil, nil
}
func (f *rpcHandlerStorage) Lookup(context.Context, rpcsource.Config, string, []tc.Outpoint) []tc.Result {
	require.False(f.t, f.active, "context network IO must not retain authorization/storage locks")
	f.networkCalls++

	return f.observations
}

func rpcHandlerPrincipal(t *testing.T, role auth.Role, now time.Time) (*authservice.Service, context.Context) {
	t.Helper()
	user := auth.User{
		ID:                 ids.UserID(uuid.New()),
		Login:              "rpc-handler-user",
		Role:               role,
		State:              auth.UserStateActive,
		CredentialsVersion: 1,
	}
	session := auth.Session{ID: ids.SessionID(uuid.New()), UserID: user.ID, State: auth.SessionStateAuthenticated,
		CredentialsVersion: 1, ExpiresAt: now.Add(time.Hour), IdleExpiresAt: now.Add(time.Hour)}
	principal, err := auth.NewPrincipal(session, user)
	require.NoError(t, err)
	rows := &authtest.Rows{User: user, Session: &session, Settings: auth.Settings{
		Policy: auth.PolicyOptional, InitializationState: auth.InitializationStateProvisioned,
	}}
	service := authtest.NewAuthorizer(rows, nil, func() time.Time { return now })

	return service, decode.WithPrincipal(t.Context(), principal)
}

func rpcHandler(
	t *testing.T,
	storage *rpcHandlerStorage,
	role auth.Role,
) (*handlers.Handler, context.Context, *sourceservice.Service) {
	t.Helper()
	now := time.Date(2026, time.November, 15, 12, 0, 0, 0, time.UTC)
	authorizer, ctx := rpcHandlerPrincipal(t, role, now)
	signerID := ids.SignerID(uuid.New())
	sources := sourceservice.New(sourceservice.Params{
		Manager:    storage,
		Authorizer: authorizer,
		Repo:       storage,
		Protector:  storage,
		Auditor:    storage,
		SignerID:   signerID,
		Now:        func() time.Time { return now },
	})
	consumer := contextservice.New(contextservice.Params{
		Manager:      storage,
		Authorizer:   authorizer,
		Transactions: storage,
		Sources:      storage,
		Protector:    storage,
		Lookup:       storage,
		SignerID:     signerID,
		Now:          func() time.Time { return now },
	})

	return handlers.New(handlers.Dependencies{RPCSources: sources, TransactionContext: consumer}), ctx, sources
}
func seedHandlerSource(t *testing.T, storage *rpcHandlerStorage) rpcsource.Metadata {
	t.Helper()
	_, ctx, sources := rpcHandler(t, storage, auth.RoleOwner)
	metadata, err := sources.Replace(ctx, decode.Principal(ctx), sourceservice.ReplaceDTO{
		ChainGID: handlerBitcoinChain,
		Config: rpcsource.Config{
			Endpoint: "https://user:secret@example.test/private?token=secret",
			Headers:  map[string]string{"Authorization": "Bearer secret"},
		},
	})
	require.NoError(t, err)

	return metadata
}

func TestHandler_ListRPCSources(t *testing.T) {
	t.Parallel()
	storage := &rpcHandlerStorage{t: t, sources: map[string]rpcsource.Source{}}
	seedHandlerSource(t, storage)
	owner, ownerContext, _ := rpcHandler(t, storage, auth.RoleOwner)
	answer, err := owner.ListRPCSources(ownerContext, oas.ListRPCSourcesParams{})
	require.NoError(t, err)
	metadata, ok := answer.(*oas.ListRPCSourcesResponse)
	require.True(t, ok)
	require.Len(t, metadata.Items, 1)
	encoded, err := json.Marshal(metadata)
	require.NoError(t, err)
	for _, sensitive := range []string{"endpoint", "headers", "Authorization", "secret", "example.test"} {
		require.NotContains(t, string(encoded), sensitive, "source management reads are metadata-only")
	}
	operator, operatorContext, _ := rpcHandler(t, storage, auth.RoleOperator)
	_, err = operator.ListRPCSources(operatorContext, oas.ListRPCSourcesParams{})
	require.ErrorIs(t, err, auth.ErrForbidden)
	require.Equal(t, http.StatusForbidden, operator.NewError(operatorContext, err).StatusCode)
}

func TestHandler_ReplaceRPCSource(t *testing.T) {
	t.Parallel()
	storage := &rpcHandlerStorage{t: t, sources: map[string]rpcsource.Source{}}
	owner, ctx, _ := rpcHandler(t, storage, auth.RoleOwner)
	invalid, err := url.Parse("ftp://user:secret@example.test/private?token=secret")
	require.NoError(t, err)
	params := oas.ReplaceRPCSourceParams{ChainGid: handlerBitcoinChain}
	_, err = owner.ReplaceRPCSource(ctx, &oas.ReplaceRPCSourceRequest{Endpoint: *invalid}, params)
	require.Error(t, err)
	require.Empty(t, storage.sources)
	require.Empty(t, storage.events)
	problem := owner.NewError(ctx, err)
	require.Equal(t, http.StatusBadRequest, problem.StatusCode)
	require.NotContains(t, err.Error(), "secret")
	problemBytes, marshalErr := json.Marshal(problem)
	require.NoError(t, marshalErr)
	require.NotContains(t, string(problemBytes), "example.test")
	require.NotContains(t, string(problemBytes), "secret")
	endpoint, err := url.Parse("https://user:secret@example.test/private?token=secret")
	require.NoError(t, err)
	firstAnswer, err := owner.ReplaceRPCSource(ctx, &oas.ReplaceRPCSourceRequest{
		Endpoint: *endpoint,
		Headers: oas.NewOptReplaceRPCSourceRequestHeaders(
			oas.ReplaceRPCSourceRequestHeaders{"Authorization": "Bearer secret"},
		),
	}, params)
	require.NoError(t, err)
	first, ok := firstAnswer.(*oas.RPCSource)
	require.True(t, ok)
	require.NotEqual(t, uuid.Nil, first.SourceID)
	secondAnswer, err := owner.ReplaceRPCSource(ctx, &oas.ReplaceRPCSourceRequest{Endpoint: *endpoint}, params)
	require.NoError(t, err)
	second, ok := secondAnswer.(*oas.RPCSource)
	require.True(t, ok)
	require.NotEqual(t, first.SourceID, second.SourceID, "full replacement must rotate source identity")
	require.Empty(t, storage.config.Headers, "omitted headers must not retain old credentials")
	encoded, err := json.Marshal(second)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "secret")
	require.NotContains(t, string(encoded), "endpoint")
	operator, operatorContext, _ := rpcHandler(t, storage, auth.RoleOperator)
	_, err = operator.ReplaceRPCSource(operatorContext, &oas.ReplaceRPCSourceRequest{Endpoint: *endpoint}, params)
	require.ErrorIs(t, err, auth.ErrForbidden)
	require.Equal(
		t,
		second.SourceID,
		storage.sources[handlerBitcoinChain].SourceID.UUID(),
		"operator must not replace source",
	)
	require.Zero(t, storage.networkCalls, "saving a source must never probe it")
}

func TestHandler_DeleteRPCSource(t *testing.T) {
	t.Parallel()
	storage := &rpcHandlerStorage{t: t, sources: map[string]rpcsource.Source{}}
	original := seedHandlerSource(t, storage)
	params := oas.DeleteRPCSourceParams{ChainGid: handlerBitcoinChain}
	operator, operatorContext, _ := rpcHandler(t, storage, auth.RoleOperator)
	_, err := operator.DeleteRPCSource(operatorContext, params)
	require.ErrorIs(t, err, auth.ErrForbidden)
	require.Equal(t, original.SourceID, storage.sources[handlerBitcoinChain].SourceID)
	owner, ctx, _ := rpcHandler(t, storage, auth.RoleOwner)
	for range 2 {
		answer, deleteErr := owner.DeleteRPCSource(ctx, params)
		require.NoError(t, deleteErr)
		require.IsType(t, &oas.DeleteRPCSourceNoContent{}, answer)
	}
	require.Empty(t, storage.sources)
	require.Equal(
		t,
		[]audit.EventType{
			audit.EventTypeRPCSourceReplaced,
			audit.EventTypeRPCSourceDeleted,
			audit.EventTypeRPCSourceDeleted,
		},
		storage.events,
	)
	require.Zero(t, storage.networkCalls)
}

func handlerBitcoinTransaction(t *testing.T) *transactiondomain.Transaction {
	t.Helper()
	chainIntent, err := bitcoin.NewIntent(handlerBitcoinChain, bitcoin.TransferParams{Inputs: []bitcoin.Input{{
		TxID: strings.Repeat("a", 64), Vout: 4, Amount: 1000, ScriptPubKey: []byte{0, 20},
	}}, To: "unused", Amount: 500})
	require.NoError(t, err)
	intent := artifacts.TransactionIntent{Version: artifacts.IntentVersion, IntentID: uuid.New(), AccountID: uuid.New(),
		AccountManifestHash: "sha256:" + strings.Repeat("1", 64), KeyEpoch: 1, ChainGID: chainIntent.ChainGID,
		Kind: chainIntent.Kind, Payload: chainIntent.Payload, CreatedAtUnixMs: 1, ExpiresAtUnixMs: 2,
	}

	return &transactiondomain.Transaction{
		IntentID:    ids.IntentID(intent.IntentID),
		IntentHash:  intent.Hash(),
		IntentBytes: intent.Canonical(),
		ChainGID:    intent.ChainGID,
		Kind:        intent.Kind,
		State:       transactiondomain.StatePendingDecision,
	}
}

func TestHandler_GetTransactionContext(t *testing.T) {
	t.Parallel()
	storage := &rpcHandlerStorage{
		t:           t,
		sources:     map[string]rpcsource.Source{},
		transaction: handlerBitcoinTransaction(t),
	}
	operator, ctx, _ := rpcHandler(t, storage, auth.RoleOperator)
	params := oas.GetTransactionContextParams{TransactionID: storage.transaction.IntentID.UUID()}
	before := string(storage.transaction.IntentBytes)
	answer, err := operator.GetTransactionContext(ctx, params)
	require.NoError(t, err)
	missingSource, ok := answer.(*oas.TransactionContext)
	require.True(t, ok)
	require.Len(t, missingSource.Items, 1)
	unavailable := missingSource.Items[0].BitcoinPrevoutContext
	require.True(t, unavailable.SourceID.Null)
	require.Equal(
		t,
		oas.BitcoinPrevoutUnavailableReasonNotConfigured,
		unavailable.Result.BitcoinPrevoutUnavailable.Reason,
	)
	require.True(t, unavailable.Result.IsBitcoinPrevoutUnavailable())
	require.Zero(t, storage.networkCalls)
	source := seedHandlerSource(t, storage)
	for _, result := range []tc.Result{
		{Status: "available", Amount: "1", ScriptPubKey: "0014", BestBlockHash: strings.Repeat("b", 64)},
		{Status: "not_found"}, tc.Unavailable(tc.ReasonUnreachable),
	} {
		storage.observations = []tc.Result{result}
		answer, err = operator.GetTransactionContext(ctx, params)
		require.NoError(t, err)
		observed, typed := answer.(*oas.TransactionContext)
		require.True(t, typed)
		require.Equal(t, storage.transaction.IntentHash, string(observed.IntentHash))
		require.Len(t, observed.Items, 1)
		input := observed.Items[0].BitcoinPrevoutContext
		require.False(t, input.SourceID.Null)
		require.Equal(t, source.SourceID.UUID(), input.SourceID.Value)
		require.Equal(t, oas.BitcoinPrevoutResultType(result.Status), input.Result.Type)
		require.False(t, input.ObservedAt.IsZero())
		require.Equal(
			t,
			transactiondomain.StatePendingDecision,
			storage.transaction.State,
			"optional evidence must not become an approval verdict",
		)
		require.Equal(t, before, string(storage.transaction.IntentBytes))
	}
	storage.transaction = nil
	missing, err := operator.GetTransactionContext(ctx, params)
	require.NoError(t, err)
	require.IsType(t, &oas.NotFoundProblem{}, missing)
}

// The wire body of every prevout answer, field for field, and the refusal of a
// status the application does not know: a stored status outside the three the
// contract spells is a backend fault, never a partial or empty item.
func TestTransactionContextWireBody(t *testing.T) {
	t.Parallel()
	best := strings.Repeat("b", 64)
	cases := []struct {
		name   string
		result tc.Result
		want   oas.BitcoinPrevoutResult
	}{
		{
			name:   "available",
			result: tc.Result{Status: "available", Amount: "125", ScriptPubKey: "0014ab", BestBlockHash: best},
			want: oas.NewBitcoinPrevoutAvailableBitcoinPrevoutResult(oas.BitcoinPrevoutAvailable{
				Status:        oas.BitcoinPrevoutAvailableStatusAvailable,
				Amount:        "125",
				ScriptPubkey:  "0014ab",
				BestBlockHash: best,
			}),
		},
		{
			name:   "not found",
			result: tc.Result{Status: "not_found"},
			want: oas.NewBitcoinPrevoutNotFoundBitcoinPrevoutResult(oas.BitcoinPrevoutNotFound{
				Status: oas.BitcoinPrevoutNotFoundStatusNotFound,
			}),
		},
		{
			name:   "unavailable",
			result: tc.Unavailable(tc.ReasonWrongNetwork),
			want: oas.NewBitcoinPrevoutUnavailableBitcoinPrevoutResult(oas.BitcoinPrevoutUnavailable{
				Status: oas.BitcoinPrevoutUnavailableStatusUnavailable,
				Reason: oas.BitcoinPrevoutUnavailableReasonWrongNetwork,
			}),
		},
	}
	for _, scenario := range cases {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			storage := &rpcHandlerStorage{
				t:            t,
				sources:      map[string]rpcsource.Source{},
				transaction:  handlerBitcoinTransaction(t),
				observations: []tc.Result{scenario.result},
			}
			source := seedHandlerSource(t, storage)
			operator, ctx, _ := rpcHandler(t, storage, auth.RoleOperator)
			answer, err := operator.GetTransactionContext(
				ctx,
				oas.GetTransactionContextParams{TransactionID: storage.transaction.IntentID.UUID()},
			)
			require.NoError(t, err)
			got, ok := answer.(*oas.TransactionContext)
			require.True(t, ok)
			require.Equal(t, storage.transaction.IntentHash, string(got.IntentHash))
			require.Len(t, got.Items, 1)
			item := got.Items[0].BitcoinPrevoutContext
			require.Equal(t, oas.BitcoinPrevoutContextKindBitcoinPrevout, item.Kind)
			require.Equal(t, int64(0), item.InputIndex)
			require.Equal(t, oas.NewNilUUID(source.SourceID.UUID()), item.SourceID)
			require.Equal(t, scenario.want, item.Result)
		})
	}

	storage := &rpcHandlerStorage{
		t:            t,
		sources:      map[string]rpcsource.Source{},
		transaction:  handlerBitcoinTransaction(t),
		observations: []tc.Result{{Status: "pending"}},
	}
	seedHandlerSource(t, storage)
	operator, ctx, _ := rpcHandler(t, storage, auth.RoleOperator)
	answer, err := operator.GetTransactionContext(
		ctx,
		oas.GetTransactionContextParams{TransactionID: storage.transaction.IntentID.UUID()},
	)
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, answer)
}
