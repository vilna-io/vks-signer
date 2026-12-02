package transaction_service

import (
	"context"
	"fmt"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

type Repository interface {
	Insert(ctx context.Context, value *transactiondomain.Transaction) (bool, error)
	GetByIntentID(ctx context.Context, intentID ids.IntentID) (*transactiondomain.Transaction, error)
	GetLockByIntentID(ctx context.Context, intentID ids.IntentID) (*transactiondomain.Transaction, error)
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

// AuditAppender writes one link of the append-only chain inside the caller's
// transaction. It opens no transaction of its own, which is what lets a
// decision and its evidence commit or roll back together.
type AuditAppender interface {
	Append(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
}

// Clock is the wall clock this service reads. A decision's time is signed into
// the artifact and compared against the intent's own window, so it is a seam
// rather than a call to time.Now buried in a branch no test can reach.
type Clock func() time.Time

type Authorizer interface {
	Authorize(
		ctx context.Context,
		principal auth.Principal,
		action auth.Action,
		targets []auth.UserID,
	) (auth.Actor, error)
}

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

type Service struct {
	authorizer   Authorizer
	humanAuditor HumanAuditAppender
	auditor      AuditAppender
	domainMapper DomainMapper
	identity     Identity
	manager      Manager
	repo         Repository
	respMapper   RespMapper
	now          Clock
}

func New(
	auditor AuditAppender,
	domainMapper DomainMapper,
	identity Identity,
	manager Manager,
	repo Repository,
	respMapper RespMapper,
	now Clock,
) *Service {
	return &Service{
		auditor:    auditor,
		authorizer: nil, humanAuditor: nil,
		domainMapper: domainMapper,
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   respMapper,
		now:          now,
	}
}

// NewAuthenticated composes management access; New remains the worker's automatic-business constructor.
func NewAuthenticated(authorizer Authorizer,
	auditor AuditAppender,
	domainMapper DomainMapper,
	identity Identity,
	manager Manager,
	repo Repository,
	respMapper RespMapper,
	now Clock,
) (*Service, error) {
	if authorizer == nil {
		return nil, fmt.Errorf("authorizer is required: %w", errorz.BackendFailure)
	}
	human, ok := auditor.(HumanAuditAppender)
	if !ok {
		return nil, fmt.Errorf("human audit appender is required: %w", errorz.BackendFailure)
	}
	value := New(auditor, domainMapper, identity, manager, repo, respMapper, now)
	value.authorizer = authorizer
	value.humanAuditor = human

	return value, nil
}

// Find returns a transaction or the public NotFound sentinel when no row exists.
func (s *Service) Find(ctx context.Context, principal auth.Principal, intentID ids.IntentID) (FindResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return FindResp{}, authorizationErr
	}
	value, err := s.repo.GetByIntentID(ctx, intentID)
	if err != nil {
		return FindResp{}, fmt.Errorf("getting transaction intent: %w", err)
	}

	if value == nil {
		return FindResp{}, fmt.Errorf(
			"this signer has no transaction with that identifier: %w", errorz.TransactionNotFound)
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
		return ListAndCountResp{}, fmt.Errorf("reading transaction filter: %w", err)
	}
	pager, err := dto.Pagination.Build()
	if err != nil {
		return ListAndCountResp{}, fmt.Errorf("validating transaction pagination: %w", err)
	}

	var (
		items []*transactiondomain.Transaction
		total int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		items, err = s.repo.SelectAll(ctx, pager.ToPagerSQL(), states...)
		if err != nil {
			return fmt.Errorf("listing transaction intents: %w", err)
		}

		total, err = s.repo.Count(ctx, states...)
		if err != nil {
			return fmt.Errorf("counting transaction intents: %w", err)
		}

		return nil
	})
	if err != nil {
		return ListAndCountResp{}, fmt.Errorf("reading transaction page: %w", err)
	}

	return s.respMapper.ToListAndCountResp(items, pager.ToPagerParams(), total), nil
}

func (s *Service) authorize(ctx context.Context, principal auth.Principal) (audit.Actor, error) {
	actor, err := s.authorizer.Authorize(ctx, principal, auth.ActionDecideTransaction, nil)
	if err != nil {
		return audit.Actor{}, fmt.Errorf("authorizing business mutation: %w", err)
	}

	return audit.Actor{UserID: actor.UserID, LoginSnapshot: actor.LoginSnapshot}, nil
}

func (s *Service) authorizeRead(ctx context.Context, p auth.Principal) error {
	if s.authorizer == nil {
		return errorz.BackendFailure
	}

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, p, auth.ActionReadWork, nil)

		if authorizeErr != nil {
			return fmt.Errorf("authorizing management read: %w", authorizeErr)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("checking current management access: %w", err)
	}

	return nil
}
