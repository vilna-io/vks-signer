package audit_service

import (
	"context"
	"fmt"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

type Repository interface {
	// LockChain serializes this signer's chain for the caller's transaction.
	LockChain(ctx context.Context) error
	Insert(ctx context.Context, value *audit.Event) error
	GetLatestBySignerID(ctx context.Context, signerID ids.SignerID) (*audit.Event, error)
	GetLatestByAccountID(ctx context.Context, accountID ids.AccountID) (*audit.Event, error)
	SelectAll(ctx context.Context, pager paging.PagerSQL) ([]*audit.Event, error)
	Count(ctx context.Context) (int64, error)
}

type Manager interface {
	Do(ctx context.Context, fn func(context.Context) error) error
	DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error
}

// Identity is the whole identity surface an append needs: who this signer is,
// and the one signature an audit event carries. It cannot sign anything else.
type Identity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignAuditEvent(ctx context.Context, value domainsigner.AuditEventCanonical) ([]byte, error)
}

type Service struct {
	authorizer Authorizer
	manager    Manager
	repo       Repository
	identity   Identity
	respMapper RespMapper
}

type Authorizer interface {
	Authorize(
		ctx context.Context,
		principal auth.Principal,
		action auth.Action,
		targets []auth.UserID,
	) (auth.Actor, error)
}

func New(manager Manager, repo Repository, identity Identity, respMapper RespMapper) *Service {
	return &Service{authorizer: nil, manager: manager, repo: repo, identity: identity, respMapper: respMapper}
}

// NewAuthenticated composes management access; New remains the worker's automatic-business constructor.
func NewAuthenticated(
	authorizer Authorizer,
	manager Manager,
	repo Repository,
	identity Identity,
	respMapper RespMapper,
) (*Service, error) {
	if authorizer == nil {
		return nil, fmt.Errorf("authorizer is required: %w", errorz.BackendFailure)
	}
	value := New(manager, repo, identity, respMapper)
	value.authorizer = authorizer

	return value, nil
}

// ListAndCount serves one page of the append-only chain together with the
// collection total, both read inside one consistent-read transaction
// so the items and the total agree.
func (s *Service) ListAndCount(ctx context.Context, principal auth.Principal, dto ListDTO) (ListAndCountResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return ListAndCountResp{}, authorizationErr
	}
	pager, err := dto.Pagination.Build()
	if err != nil {
		return ListAndCountResp{}, fmt.Errorf("validating audit pagination: %w", err)
	}

	var (
		items []*audit.Event
		total int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		items, err = s.repo.SelectAll(ctx, pager.ToPagerSQL())
		if err != nil {
			return fmt.Errorf("listing audit events: %w", err)
		}

		total, err = s.repo.Count(ctx)
		if err != nil {
			return fmt.Errorf("counting audit events: %w", err)
		}

		return nil
	})
	if err != nil {
		return ListAndCountResp{}, fmt.Errorf("reading audit-event page: %w", err)
	}

	return s.respMapper.ToListAndCountResp(items, pager.ToPagerParams(), total), nil
}

func (s *Service) authorizeRead(ctx context.Context, p auth.Principal) error {
	if s.authorizer == nil {
		return errorz.BackendFailure
	}

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, p, auth.ActionReadAudit, nil)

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
