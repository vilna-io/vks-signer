package transactioncontextservice

import (
	"context"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	tx "github.com/vilna-io/vks-signer/internal/domain/transaction"
	tc "github.com/vilna-io/vks-signer/internal/domain/transactioncontext"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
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
	GetByIntentID(ctx context.Context, intentID ids.IntentID) (*tx.Transaction, bool, error)
}
type Sources interface {
	Get(ctx context.Context, chain string) (rpcsource.Source, bool, error)
}
type Lookup interface {
	Lookup(ctx context.Context, config rpcsource.Config, chain string, inputs []tc.Outpoint) []tc.Result
}
type Service struct {
	manager      Manager
	authorizer   Authorizer
	transactions Transactions
	sources      Sources
	protector    Protector
	lookup       Lookup
	signerID     ids.SignerID
	now          func() time.Time
}

// Protector is the local RPC configuration purpose of the key custodian, never
// root custody.
type Protector interface {
	SealRPCSource(ctx context.Context, binding rpcsource.Binding, config rpcsource.Config) ([]byte, error)
	OpenRPCSource(ctx context.Context, binding rpcsource.Binding, ciphertext []byte) (rpcsource.Config, error)
}

// Params is New's argument. It is a struct because eight positional parameters
// of port types is a call nobody can read, and a transposed pair of them would
// compile.
type Params struct {
	Manager      Manager
	Authorizer   Authorizer
	Transactions Transactions
	Sources      Sources
	Protector    Protector
	Lookup       Lookup
	SignerID     ids.SignerID
	Now          func() time.Time
}

func New(params Params) *Service {
	return &Service{
		manager:      params.Manager,
		authorizer:   params.Authorizer,
		transactions: params.Transactions,
		sources:      params.Sources,
		protector:    params.Protector,
		lookup:       params.Lookup,
		signerID:     params.SignerID,
		now:          params.Now,
	}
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
	if len(captured.inputs) == 0 {
		return GetResp{Item: view.TransactionContextView{
			IntentHash: captured.intentHash,
			Items:      []view.TransactionContextItemView{},
		}}, nil
	}
	observed, err := s.observe(ctx, captured)
	if err != nil {
		return GetResp{}, err
	}
	if len(observed) != len(captured.inputs) {
		return GetResp{}, werr.Wrapf(errorz.BackendFailure, "invalid local observation count")
	}
	items := make([]tc.Item, len(captured.inputs))
	for i, observation := range observed {
		var sourceID null.Null[ids.RPCSourceID]
		if captured.configured {
			selectedID := captured.source.SourceID
			sourceID = null.From(selectedID)
		}
		items[i] = tc.Item{InputIndex: i, SourceID: sourceID, ObservedAt: s.now(), Result: observation}
	}
	item, err := toTransactionContextView(captured.intentHash, items)
	if err != nil {
		return GetResp{}, err
	}

	return GetResp{Item: item}, nil
}
func (s *Service) capture(ctx context.Context, principal auth.Principal, intentID ids.IntentID) (capturedRead, error) {
	var captured capturedRead
	err := s.manager.Do(ctx, func(local context.Context) error {
		var readErr error
		captured, readErr = s.readAuthorized(local, principal, intentID)

		return readErr
	})
	if err != nil {
		return capturedRead{}, werr.Wrapf(err, "capturing local transaction context")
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
		return capturedRead{}, werr.Wrapf(authorizeErr, "authorizing transaction context")
	}
	stored, found, readErr := s.transactions.GetByIntentID(ctx, intentID)
	if readErr != nil {
		return capturedRead{}, werr.Wrapf(readErr, "reading context intent")
	}
	if !found {
		return capturedRead{}, werr.Wrap(errorz.TransactionNotFound)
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
		return capturedRead{}, werr.Wrapf(readErr, "reading context source")
	}

	return captured, nil
}

func (s *Service) observe(ctx context.Context, captured capturedRead) ([]tc.Result, error) {
	if !captured.configured {
		observed := make([]tc.Result, len(captured.inputs))
		for i := range observed {
			observed[i] = tc.Unavailable(tc.ReasonNotConfigured)
		}

		return observed, nil
	}
	config, openErr := s.protector.OpenRPCSource(ctx, rpcsource.Binding{
		SignerID: s.signerID, ChainGID: captured.chain, SourceID: captured.source.SourceID,
	}, captured.source.ConfigCiphertext)
	if openErr != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "opening stored RPC configuration")
	}
	if captured.source.ChainGID != captured.chain {
		return nil, werr.Wrapf(errorz.StorageFailure, "invalid stored RPC configuration")
	}
	validationErr := rpcsource.Validate(captured.chain, config)
	if validationErr != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "invalid stored RPC configuration")
	}

	return s.lookup.Lookup(ctx, config, captured.source.ChainGID, captured.inputs), nil
}
