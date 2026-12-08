package transactioncontextservice_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	"github.com/vilna-io/vks-core/protocol"

	service "github.com/vilna-io/vks-signer/internal/app/transactioncontextservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	tx "github.com/vilna-io/vks-signer/internal/domain/transaction"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

type contextFixture struct {
	active              bool
	denied              bool
	source              *rpcsource.Source
	transaction         *tx.Transaction
	calls               int
	t                   *testing.T
	unavailable         tc.Reason
	observed            *tc.Result
	storageErr          error
	replaceDuringLookup bool
}

func (c *contextFixture) Do(ctx context.Context, fn func(context.Context) error) error {
	c.active = true
	defer func() { c.active = false }()

	return fn(ctx)
}

func (c *contextFixture) Authorize(
	context.Context,
	auth.Principal,
	auth.Action,
	[]auth.UserID,
) (auth.Actor, error) {
	if c.denied {
		return auth.Actor{}, auth.ErrForbidden
	}

	return auth.Actor{}, nil
}
func (c *contextFixture) GetByIntentID(context.Context, ids.IntentID) (*tx.Transaction, bool, error) {
	return c.transaction, c.transaction != nil, nil
}
func (c *contextFixture) Get(context.Context, string) (rpcsource.Source, bool, error) {
	if c.source == nil {
		return rpcsource.Source{}, false, c.storageErr
	}

	return *c.source, true, c.storageErr
}
func (*contextFixture) SealRPCSource(context.Context, rpcsource.Binding, rpcsource.Config) ([]byte, error) {
	panic("read path")
}
func (*contextFixture) OpenRPCSource(context.Context, rpcsource.Binding, []byte) (rpcsource.Config, error) {
	return rpcsource.Config{Endpoint: "http://example.test", Headers: map[string]string{}}, nil
}

func (c *contextFixture) Lookup(
	_ context.Context,
	_ rpcsource.Config,
	_ string,
	inputs []tc.Outpoint,
) []tc.Result {
	require.False(c.t, c.active, "network must release authorization/storage locks")
	require.Len(c.t, inputs, 1)
	require.Equal(c.t, uint32(7), inputs[0].Vout)
	require.Equal(c.t, strings.Repeat("a", 64), inputs[0].TxID)
	if c.replaceDuringLookup {
		metadata := rpcsource.Metadata{
			ChainGID: c.transaction.ChainGID,
			SourceID: ids.RPCSourceID(uuid.New()),
		}
		c.source = &rpcsource.Source{Metadata: metadata, ConfigCiphertext: []byte{2}}
	}
	c.calls++
	out := make([]tc.Result, len(inputs))
	for i := range out {
		out[i] = tc.Unavailable(c.unavailable)
		if c.observed != nil {
			out[i] = *c.observed
		}
	}

	return out
}
func fixtureTransaction(t *testing.T, kind protocol.IntentKind) *tx.Transaction {
	t.Helper()
	chain := "bip122:000000000019d6689c085ae165831e93"
	inputs := []bitcoin.Input{{TxID: strings.Repeat("a", 64), Vout: 7, Amount: 42, ScriptPubKey: []byte{0, 20}}}
	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{Inputs: inputs, To: "unused", Amount: 1, Change: 0})
	require.NoError(t, err)
	if kind == bitcoin.ActionTransaction.Kind() {
		payload, err = bitcoin.EncodeTransaction(bitcoin.TransactionParams{Version: 2, Inputs: inputs,
			Outputs: []bitcoin.Output{{Amount: 1, ScriptPubKey: []byte{0, 20}}}})
		require.NoError(t, err)
	}
	intent := artifacts.TransactionIntent{
		Version:   artifacts.IntentVersion,
		IntentID:  uuid.New(),
		AccountID: uuid.New(),
		AccountManifestHash: "sha256:" + strings.Repeat(
			"1",
			64,
		),
		KeyEpoch:        1,
		ChainGID:        chain,
		Kind:            kind,
		Payload:         payload,
		CreatedAtUnixMs: 1,
		ExpiresAtUnixMs: 2,
	}

	return &tx.Transaction{IntentID: ids.IntentID(intent.IntentID), IntentBytes: intent.Canonical(),
		IntentHash: intent.Hash(), ChainGID: chain, Kind: kind, State: tx.StatePendingDecision}
}
func TestAcceptedInputsBothKindsAndReleasedLocks(t *testing.T) {
	t.Parallel()
	for _, kind := range []protocol.IntentKind{bitcoin.ActionTransfer.Kind(), bitcoin.ActionTransaction.Kind()} {
		fixture := &contextFixture{
			t:                   t,
			transaction:         fixtureTransaction(t, kind),
			unavailable:         tc.ReasonUnreachable,
			replaceDuringLookup: true,
		}
		sourceID := ids.RPCSourceID(uuid.New())
		metadata := rpcsource.Metadata{ChainGID: fixture.transaction.ChainGID, SourceID: sourceID}
		fixture.source = &rpcsource.Source{Metadata: metadata, ConfigCiphertext: []byte{1}}
		consumer := service.New(service.Params{
			Manager:      fixture,
			Authorizer:   fixture,
			Transactions: fixture,
			Sources:      fixture,
			Protector:    fixture,
			Lookup:       fixture,
			SignerID:     ids.SignerID(uuid.New()),
			Now:          time.Now,
		})
		before := string(fixture.transaction.IntentBytes)
		got, err := consumer.Get(t.Context(), auth.Principal{}, fixture.transaction.IntentID)
		require.NoError(t, err)
		require.Equal(t, 1, fixture.calls)
		require.Equal(t, fixture.transaction.IntentHash, got.Item.IntentHash)
		require.Len(t, got.Item.Items, 1)
		require.True(t, got.Item.Items[0].SourceID.Valid)
		require.Equal(t, sourceID.UUID(), got.Item.Items[0].SourceID.Val)
		require.Equal(t, view.PrevoutUnavailableView{Reason: "unreachable"}, got.Item.Items[0].Result)
		require.Equal(t, tx.StatePendingDecision, fixture.transaction.State)
		require.Equal(t, before, string(fixture.transaction.IntentBytes))
		fixture.source = nil
		got, err = consumer.Get(t.Context(), auth.Principal{}, fixture.transaction.IntentID)
		require.NoError(t, err)
		require.Equal(t, view.PrevoutUnavailableView{Reason: "not_configured"}, got.Item.Items[0].Result)
		require.False(t, got.Item.Items[0].SourceID.Valid)
		require.Equal(t, 1, fixture.calls)
		fixture.denied = true
		_, err = consumer.Get(t.Context(), auth.Principal{}, fixture.transaction.IntentID)
		require.ErrorIs(t, err, auth.ErrForbidden)
		fixture.denied = false
		fixture.transaction = nil
		_, err = consumer.Get(t.Context(), auth.Principal{}, ids.IntentID{})
		require.ErrorIs(t, err, errorz.TransactionNotFound)
	}
}
func TestUnsupportedConsumerEmptyAndLocalStorageErrorRemainsError(t *testing.T) {
	t.Parallel()
	fixture := &contextFixture{
		t:           t,
		transaction: fixtureTransaction(t, bitcoin.ActionTransfer.Kind()),
		storageErr:  errorz.StorageFailure,
	}
	consumer := service.New(service.Params{
		Manager:      fixture,
		Authorizer:   fixture,
		Transactions: fixture,
		Sources:      fixture,
		Protector:    fixture,
		Lookup:       fixture,
		SignerID:     ids.SignerID(uuid.New()),
		Now:          time.Now,
	})
	_, err := consumer.Get(t.Context(), auth.Principal{}, fixture.transaction.IntentID)
	require.ErrorIs(t, err, errorz.StorageFailure)
	fixture.transaction.ChainGID = "eip155:1"
	got, err := consumer.Get(t.Context(), auth.Principal{}, fixture.transaction.IntentID)
	require.NoError(t, err)
	require.NotNil(t, got.Item.Items)
	require.Empty(t, got.Item.Items)
	require.Zero(t, fixture.calls)
}

// Every status the lookup can answer becomes its own sealed variant; a status
// outside them fails the whole read as a backend fault instead of yielding a
// partial or empty item.
func TestObservationsBecomeSealedVariantsAndUnknownStatusFails(t *testing.T) {
	t.Parallel()
	best := strings.Repeat("c", 64)
	cases := []struct {
		name   string
		result tc.Result
		want   view.PrevoutResultView
	}{
		{
			"available",
			tc.Result{Status: "available", Amount: "9", ScriptPubKey: "0014", BestBlockHash: best},
			view.PrevoutAvailableView{Amount: "9", ScriptPubKey: "0014", BestBlockHash: best},
		},
		{"not found", tc.Result{Status: "not_found"}, view.PrevoutNotFoundView{}},
		{
			"unavailable",
			tc.Unavailable(tc.ReasonRPCError),
			view.PrevoutUnavailableView{Reason: "rpc_error"},
		},
	}
	for _, scenario := range cases {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			consumer, fixture := observedConsumer(t, scenario.result)
			got, err := consumer.Get(t.Context(), auth.Principal{}, fixture.transaction.IntentID)
			require.NoError(t, err)
			require.Len(t, got.Item.Items, 1)
			require.Equal(t, scenario.want, got.Item.Items[0].Result)
		})
	}

	consumer, fixture := observedConsumer(t, tc.Result{Status: "pending"})
	got, err := consumer.Get(t.Context(), auth.Principal{}, fixture.transaction.IntentID)
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Zero(t, got)
}

func observedConsumer(t *testing.T, observed tc.Result) (*service.Service, *contextFixture) {
	t.Helper()
	fixture := &contextFixture{
		t:           t,
		transaction: fixtureTransaction(t, bitcoin.ActionTransfer.Kind()),
		observed:    &observed,
	}
	metadata := rpcsource.Metadata{ChainGID: fixture.transaction.ChainGID, SourceID: ids.RPCSourceID(uuid.New())}
	fixture.source = &rpcsource.Source{Metadata: metadata, ConfigCiphertext: []byte{1}}

	return service.New(service.Params{
		Manager:      fixture,
		Authorizer:   fixture,
		Transactions: fixture,
		Sources:      fixture,
		Protector:    fixture,
		Lookup:       fixture,
		SignerID:     ids.SignerID(uuid.New()),
		Now:          time.Now,
	}), fixture
}
