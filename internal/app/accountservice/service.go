package accountservice

import (
	"context"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// AccountReader is the read side of the accounts table: one account by its
// identifier, and the page and total the listing needs.
type AccountReader interface {
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, bool, error)
	SelectAll(ctx context.Context, pager paging.PagerSQL) ([]*account.Account, error)
	Count(ctx context.Context) (int64, error)
}

type Manager interface {
	Do(ctx context.Context, fn func(ctx context.Context) error) error
	DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error
}

// Service is the manager-facing read surface of the accounts this signer
// holds. Admission and closure are the signer process's own calls (Lifecycle).
type Service struct {
	authorizer Authorizer
	manager    Manager
	accounts   AccountReader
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

// New composes management access. The authorizer is required: a read with no
// one to ask is refused at composition rather than at the first request.
func New(authorizer Authorizer, manager Manager, accounts AccountReader, respMapper RespMapper) (*Service, error) {
	if authorizer == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "authorizer is required")
	}

	return &Service{authorizer: authorizer, manager: manager, accounts: accounts, respMapper: respMapper}, nil
}

// Find returns an account or the public NotFound sentinel when no row exists.
func (s *Service) Find(ctx context.Context, principal auth.Principal, accountID ids.AccountID) (FindResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return FindResp{}, authorizationErr
	}
	value, found, err := s.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return FindResp{}, werr.Wrapf(err, "getting account")
	}

	if !found {
		return FindResp{}, werr.Wrapf(errorz.AccountNotFound, "this signer has no account with that identifier")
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
	pager, err := dto.Pagination.Build()
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "validating account pagination")
	}

	var (
		items []*account.Account
		total int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		items, err = s.accounts.SelectAll(ctx, pager.ToPagerSQL())
		if err != nil {
			return werr.Wrapf(err, "listing accounts")
		}

		total, err = s.accounts.Count(ctx)
		if err != nil {
			return werr.Wrapf(err, "counting accounts")
		}

		return nil
	})
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "reading account page")
	}

	return s.respMapper.ToListAndCountResp(items, pager.ToPagerParams(), total), nil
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
