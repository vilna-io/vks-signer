package transactionservice

import (
	"context"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

type Repository interface {
	GetByIntentID(ctx context.Context, intentID ids.IntentID) (*transactiondomain.Transaction, bool, error)
	GetLockByIntentID(ctx context.Context, intentID ids.IntentID) (*transactiondomain.Transaction, bool, error)
	UpdateDecision(ctx context.Context, value *transactiondomain.Transaction) (int64, error)
	SelectAll(
		ctx context.Context,
		pager paging.PagerSQL,
		states ...transactiondomain.State,
	) ([]*transactiondomain.Transaction, error)
	Count(ctx context.Context, states ...transactiondomain.State) (int64, error)
}

type Manager interface {
	Do(ctx context.Context, fn func(ctx context.Context) error) error
	DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error
}

type Authorizer interface {
	Authorize(
		ctx context.Context,
		principal auth.Principal,
		action auth.Action,
		targets []auth.UserID,
	) (auth.Actor, error)
}

// HumanAuditAppender writes one link of the append-only chain inside the
// caller's transaction, attributed to the human who decided. It opens no
// transaction of its own, which is what lets a decision and its evidence commit
// or roll back together.
type HumanAuditAppender interface {
	AppendWithActor(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
		actor audit.Actor,
	) (*audit.Event, error)
}

// Service is the manager-facing surface over transaction intents: the reads and
// the decision. The Hub's announcements are the signer process's own half
// (Announcements).
type Service struct {
	authorizer   Authorizer
	auditor      HumanAuditAppender
	domainMapper DomainMapper
	identity     Identity
	manager      Manager
	repo         Repository
	respMapper   RespMapper
	now          func() time.Time
}

// Params is New's argument. It is a struct because eight positional parameters
// of port types is a call nobody can read, and a transposed pair of them would
// compile.
type Params struct {
	Authorizer   Authorizer
	Auditor      HumanAuditAppender
	DomainMapper DomainMapper
	Identity     Identity
	Manager      Manager
	Repo         Repository
	RespMapper   RespMapper
	Now          func() time.Time
}

// New composes management access. The authorizer and the human-attributing
// auditor are required: a decision with no one to ask or no one to name is
// refused at composition rather than at the first request.
func New(params Params) (*Service, error) {
	if params.Authorizer == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "authorizer is required")
	}
	if params.Auditor == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "human audit appender is required")
	}

	return &Service{
		authorizer:   params.Authorizer,
		auditor:      params.Auditor,
		domainMapper: params.DomainMapper,
		identity:     params.Identity,
		manager:      params.Manager,
		repo:         params.Repo,
		respMapper:   params.RespMapper,
		now:          params.Now,
	}, nil
}

// Find returns a transaction or the public NotFound sentinel when no row exists.
func (s *Service) Find(ctx context.Context, principal auth.Principal, intentID ids.IntentID) (FindResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return FindResp{}, authorizationErr
	}
	value, found, err := s.repo.GetByIntentID(ctx, intentID)
	if err != nil {
		return FindResp{}, werr.Wrapf(err, "getting transaction intent")
	}

	if !found {
		return FindResp{}, werr.Wrapf(errorz.TransactionNotFound, "this signer has no transaction with that identifier")
	}

	return s.respMapper.ToOneResp(value), nil
}

// ListAndCount pages the collection and counts it inside one consistent-read
// transaction, so the items and the total agree.
func (s *Service) ListAndCount(ctx context.Context, principal auth.Principal, dto ListDTO) (ListAndCountResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return ListAndCountResp{}, authorizationErr
	}
	states, err := s.domainMapper.ToFilter(dto.Filter)
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "reading transaction filter")
	}
	pager, err := dto.Pagination.Build()
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "validating transaction pagination")
	}

	var (
		items []*transactiondomain.Transaction
		total int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		items, err = s.repo.SelectAll(ctx, pager.ToPagerSQL(), states...)
		if err != nil {
			return werr.Wrapf(err, "listing transaction intents")
		}

		total, err = s.repo.Count(ctx, states...)
		if err != nil {
			return werr.Wrapf(err, "counting transaction intents")
		}

		return nil
	})
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "reading transaction page")
	}

	return s.respMapper.ToListAndCountResp(items, pager.ToPagerParams(), total), nil
}

func (s *Service) authorize(ctx context.Context, principal auth.Principal) (audit.Actor, error) {
	actor, err := s.authorizer.Authorize(ctx, principal, auth.ActionDecideTransaction, nil)
	if err != nil {
		return audit.Actor{}, werr.Wrapf(err, "authorizing business mutation")
	}

	return audit.Actor{UserID: actor.UserID, LoginSnapshot: actor.LoginSnapshot}, nil
}

func (s *Service) authorizeRead(ctx context.Context, p auth.Principal) error {
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, p, auth.ActionReadWork, nil)

		if authorizeErr != nil {
			return werr.Wrapf(authorizeErr, "authorizing management read")
		}

		return nil
	})
	if err != nil {
		return werr.Wrapf(err, "checking current management access")
	}

	return nil
}
