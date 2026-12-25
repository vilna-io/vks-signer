package auditservice

import (
	"context"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ChainRepository is the append-only chain's storage seam: the lock that
// serializes it, the head reads that continue it and the insert that extends it.
type ChainRepository interface {
	// LockChain serializes this signer's chain for the caller's transaction.
	LockChain(ctx context.Context) error
	Insert(ctx context.Context, value *audit.Event) error
	GetLatestBySignerID(ctx context.Context, signerID ids.SignerID) (*audit.Event, bool, error)
	GetLatestByAccountID(ctx context.Context, accountID ids.AccountID) (*audit.Event, bool, error)
	// FindByTypeAndPayload reads the earliest event of one of
	// audit.RecordedOnceTypes with the payload hash, and refuses any other
	// type.
	FindByTypeAndPayload(ctx context.Context, eventType audit.EventType, payloadHash string) (*audit.Event, bool, error)
}

// EventReader is the page read the management listing makes.
type EventReader interface {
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

// Service is the management listing of the chain: an authorized, consistent
// read of one page. The chain itself is extended by Chain.
type Service struct {
	authorizer Authorizer
	manager    Manager
	events     EventReader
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

// New composes management access. The authorizer is required: a listing with
// no one to ask is refused at composition rather than at the first request.
func New(authorizer Authorizer, manager Manager, events EventReader, respMapper RespMapper) (*Service, error) {
	if authorizer == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "authorizer is required")
	}

	return &Service{authorizer: authorizer, manager: manager, events: events, respMapper: respMapper}, nil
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
		return ListAndCountResp{}, werr.Wrapf(err, "validating audit pagination")
	}

	var (
		items []*audit.Event
		total int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		items, err = s.events.SelectAll(ctx, pager.ToPagerSQL())
		if err != nil {
			return werr.Wrapf(err, "listing audit events")
		}

		total, err = s.events.Count(ctx)
		if err != nil {
			return werr.Wrapf(err, "counting audit events")
		}

		return nil
	})
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "reading audit-event page")
	}

	return s.respMapper.ToListAndCountResp(items, pager.ToPagerParams(), total), nil
}

func (s *Service) authorizeRead(ctx context.Context, p auth.Principal) error {
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, p, auth.ActionReadAudit, nil)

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
