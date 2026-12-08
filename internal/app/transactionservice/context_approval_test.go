package transactionservice_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain/bitcoin"

	contextservice "github.com/vilna-io/vks-signer/internal/app/transactioncontextservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/view"
)

type contextSources struct{ source *rpcsource.Source }

func (s contextSources) Get(context.Context, string) (rpcsource.Source, bool, error) {
	if s.source == nil {
		return rpcsource.Source{}, false, nil
	}

	return *s.source, true, nil
}
func (contextSources) SealRPCSource(context.Context, rpcsource.Binding, rpcsource.Config) ([]byte, error) {
	panic("read-only context")
}
func (contextSources) OpenRPCSource(context.Context, rpcsource.Binding, []byte) (rpcsource.Config, error) {
	return rpcsource.Config{Endpoint: "http://example.test", Headers: map[string]string{}}, nil
}

type unavailableContextLookup struct {
	manager *testManager
	t       *testing.T
}

func (l unavailableContextLookup) Lookup(context.Context, rpcsource.Config, string, []tc.Outpoint) []tc.Result {
	require.False(l.t, l.manager.inTransaction, "context IO must release auth/storage locks")

	return []tc.Result{tc.Unavailable(tc.ReasonUnreachable)}
}

func TestMissingOrUnreachableContextDoesNotChangeApprovalEligibility(t *testing.T) {
	t.Parallel()
	for _, configured := range []bool{false, true} {
		manager := &testManager{}
		accepted := pendingIntent(t)
		accepted.ChainGID = "bip122:000000000019d6689c085ae165831e93"
		payload, err := bitcoin.EncodeIntent(
			bitcoin.TxIntent{
				Inputs: []bitcoin.Input{
					{TxID: strings.Repeat("a", 64), Vout: 1, Amount: 1000, ScriptPubKey: []byte{0, 20}},
				},
				To:     "unused",
				Amount: 500,
				Change: 0,
			},
		)
		require.NoError(t, err)
		accepted.Payload = payload
		repo := &testRepository{manager: manager, item: pendingTransaction(t)}
		repo.item.ChainGID = accepted.ChainGID
		repo.item.IntentBytes = accepted.Canonical()
		repo.item.IntentHash = accepted.Hash()
		sources := contextSources{}
		expected := tc.ReasonNotConfigured
		if configured {
			metadata := rpcsource.Metadata{ChainGID: accepted.ChainGID, SourceID: ids.RPCSourceID(uuid.New())}
			sources.source = &rpcsource.Source{Metadata: metadata, ConfigCiphertext: []byte{1}}
			expected = tc.ReasonUnreachable
		}
		rows, principal, clock := authtest.NewRows(t, testNow)
		authorizer := authtest.NewAuthorizer(rows, nil, clock)
		lookup := contextservice.New(contextservice.Params{
			Manager:      manager,
			Authorizer:   authorizer,
			Transactions: repo,
			Sources:      sources,
			Protector:    sources,
			Lookup:       unavailableContextLookup{manager: manager, t: t},
			SignerID:     ids.SignerID(uuid.New()),
			Now:          testNow,
		})
		before := string(repo.item.IntentBytes)
		observed, err := lookup.Get(t.Context(), principal, repo.item.IntentID)
		require.NoError(t, err)
		require.Len(t, observed.Item.Items, 1)
		require.Equal(t, view.PrevoutUnavailableView{Reason: expected.String()}, observed.Item.Items[0].Result)
		require.Equal(t, before, string(repo.item.IntentBytes))
		service := newDecisionService(t, repo, manager, newTestIdentity(t, manager), &testAuditor{manager: manager})
		approved, err := service.Decide(t.Context(), decideDTO(repo, transactiondomain.DecisionApproved))
		require.NoError(t, err)
		require.Equal(t, string(transactiondomain.StateApproved), approved.Item.State)
		require.Equal(t, before, string(repo.item.IntentBytes))
	}
}
