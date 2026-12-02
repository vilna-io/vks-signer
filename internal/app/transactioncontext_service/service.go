package transactioncontext_service

import (
	"context"
	"fmt"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	tx "github.com/vilna-io/vks-signer/internal/domain/transaction"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

type Manager interface {
	Do(ctx context.Context, fn func(context.Context) error) error
}
type Authorizer interface {
	Authorize(
		ctx context.Context,
		principal auth.Principal,
		action auth.Action,
		targets []auth.UserID,
	) (auth.Actor, error)
}
type Transactions interface {
	GetByIntentID(ctx context.Context, intentID ids.IntentID) (*tx.Transaction, error)
}
type Sources interface {
	Get(ctx context.Context, chain string) (rpcsource.Source, bool, error)
}
type Lookup interface {
	Lookup(ctx context.Context, config rpcsource.Config, chain string, inputs []tc.Outpoint) []tc.Result
}
type Clock func() time.Time
type Service struct {
	manager      Manager
	authorizer   Authorizer
	transactions Transactions
	sources      Sources
	protector    rpcsource.Protector
	lookup       Lookup
	signerID     ids.SignerID
	now          Clock
}

func New(manager Manager, authorizer Authorizer, transactions Transactions, sources Sources,
	protector rpcsource.Protector, lookup Lookup, signerID ids.SignerID, now Clock) *Service {
	return &Service{manager: manager, authorizer: authorizer, transactions: transactions, sources: sources,
		protector: protector, lookup: lookup, signerID: signerID, now: now}
}

type capturedRead struct {
	intentHash string
	chain      string
	inputs     []tc.Outpoint
	source     rpcsource.Source
	configured bool
}

func (s *Service) Get(ctx context.Context, principal auth.Principal, intentID ids.IntentID) (GetResp, error) {
	// capture returns only after authorization and storage transactions release all locks.
	captured, err := s.capture(ctx, principal, intentID)
	if err != nil {
		return GetResp{}, err
	}
	result := GetResp{IntentHash: captured.intentHash, Items: []tc.Item{}}
	if len(captured.inputs) == 0 {
		return result, nil
	}
	observed, err := s.observe(ctx, captured)
	if err != nil {
		return GetResp{}, err
	}
	if len(observed) != len(captured.inputs) {
		return GetResp{}, fmt.Errorf("invalid local observation count: %w", errorz.BackendFailure)
	}
	result.Items = make([]tc.Item, len(captured.inputs))
	for i, observation := range observed {
		var sourceID *ids.RPCSourceID
		if captured.configured {
			selectedID := captured.source.SourceID
			sourceID = &selectedID
		}
		result.Items[i] = tc.Item{InputIndex: i, SourceID: sourceID, ObservedAt: s.now(), Result: observation}
	}

	return result, nil
}
func (s *Service) capture(ctx context.Context, principal auth.Principal, intentID ids.IntentID) (capturedRead, error) {
	var captured capturedRead
	err := s.manager.Do(ctx, func(local context.Context) error {
		var readErr error
		captured, readErr = s.readAuthorized(local, principal, intentID)

		return readErr
	})
	if err != nil {
		return capturedRead{}, fmt.Errorf("capturing local transaction context: %w", err)
	}

	return captured, nil
}

// readAuthorized captures only local data inside capture's short transaction.
func (s *Service) readAuthorized(
	ctx context.Context,
	principal auth.Principal,
	intentID ids.IntentID,
) (capturedRead, error) {
	_, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionReadWork, nil)
	if authorizeErr != nil {
		return capturedRead{}, fmt.Errorf("authorizing transaction context: %w", authorizeErr)
	}
	stored, readErr := s.transactions.GetByIntentID(ctx, intentID)
	if readErr != nil {
		return capturedRead{}, fmt.Errorf("reading context intent: %w", readErr)
	}
	if stored == nil {
		return capturedRead{}, errorz.TransactionNotFound
	}
	var captured capturedRead
	captured.intentHash = stored.IntentHash
	captured.chain = stored.ChainGID
	captured.inputs, readErr = acceptedOutpoints(stored)
	if readErr != nil || len(captured.inputs) == 0 {
		return captured, readErr
	}
	captured.source, captured.configured, readErr = s.sources.Get(ctx, captured.chain)
	if readErr != nil {
		return capturedRead{}, fmt.Errorf("reading context source: %w", readErr)
	}

	return captured, nil
}

func (s *Service) observe(ctx context.Context, captured capturedRead) ([]tc.Result, error) {
	if !captured.configured {
		observed := make([]tc.Result, len(captured.inputs))
		for i := range observed {
			observed[i] = tc.Unavailable(tc.NotConfigured)
		}

		return observed, nil
	}
	config, openErr := s.protector.OpenRPCSource(ctx, rpcsource.Binding{
		SignerID: s.signerID, ChainGID: captured.chain, SourceID: captured.source.SourceID,
	}, captured.source.ConfigCiphertext)
	if openErr != nil {
		return nil, fmt.Errorf("opening stored RPC configuration: %w", errorz.StorageFailure)
	}
	if captured.source.ChainGID != captured.chain {
		return nil, fmt.Errorf("invalid stored RPC configuration: %w", errorz.StorageFailure)
	}
	validationErr := rpcsource.Validate(captured.chain, config)
	if validationErr != nil {
		return nil, fmt.Errorf("invalid stored RPC configuration: %w", errorz.StorageFailure)
	}

	return s.lookup.Lookup(ctx, config, captured.source.ChainGID, captured.inputs), nil
}
