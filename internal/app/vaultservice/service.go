package vaultservice

import (
	"context"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Repository is the vaults table as the management service uses it: by id, under
// lock for a decision, and paged.
type Repository interface {
	GetByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
	GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error)
	UpdateDecision(ctx context.Context, value *vault.Vault) (int64, error)
	SelectAll(ctx context.Context, pager paging.PagerSQL, states ...vault.State) ([]*vault.Vault, error)
	Count(ctx context.Context, states ...vault.State) (int64, error)
}

type Manager interface {
	Do(ctx context.Context, fn func(ctx context.Context) error) error
	DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error
}

// Identity is the whole identity surface a manager's vault decision needs:
// who this signer is, and the ONE signature a vault acceptance carries.
//
// It is deliberately not a general signing capability. The custodian behind it
// can sign several different domains; what this service may ask for is the
// vault-decision domain and nothing else, so a bug here cannot produce bytes
// that verify as an enrollment challenge or an audit link.
//
// The private key never crosses this boundary. This service builds the
// artifact, hands over its canonical bytes and sets the signature it gets back
// — the same division auditservice already uses for the audit chain.
type Identity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignVaultDecisionCanonical(
		ctx context.Context,
		value domainsigner.VaultDecisionCanonical,
	) ([]byte, error)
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

// Service is the manager-facing surface over vaults: the reads and the
// decision. The Hub's announcements are the signer process's own half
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

// Find returns a vault or the public NotFound sentinel when no row exists. A
// vault this signer is only joining through a later version is not one of
// its vaults, and is not found either.
func (s *Service) Find(ctx context.Context, principal auth.Principal, vaultID ids.VaultID) (FindResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return FindResp{}, authorizationErr
	}
	value, found, err := s.repo.GetByVaultID(ctx, vaultID)
	if err != nil {
		return FindResp{}, werr.Wrapf(err, "getting vault")
	}

	if !found || value.State == vault.StateJoining {
		return FindResp{}, werr.Wrapf(errorz.VaultNotFound, "this signer has no vault with that identifier")
	}

	return s.respMapper.ToOneResp(value), nil
}

// ListAndCount pages the collection and counts it inside one consistent-read
// transaction, so the items and the total agree.
//
// The filter is applied in the DATABASE, before the count and before the page.
// The invitation surface is the caller this matters for: an invitation is a
// vault in `invited` and nothing else, so the page it
// asks for and the total it is told must both be about that slice. Paging the
// whole collection and dropping the decided rows afterwards produced a page of
// decided vaults as zero items beside a total that counted them — an empty
// invitation screen with work outstanding.
func (s *Service) ListAndCount(ctx context.Context, principal auth.Principal, dto ListDTO) (ListAndCountResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return ListAndCountResp{}, authorizationErr
	}
	state, err := s.domainMapper.ToFilter(dto.Filter)
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "reading the vault filter")
	}

	pager, err := dto.Pagination.Build()
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "validating vault pagination")
	}

	var (
		items []*vault.Vault
		total int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		items, total, err = s.page(ctx, state, pager)

		return err
	})
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "reading vault page")
	}

	return s.respMapper.ToListAndCountResp(items, pager.ToPagerParams(), total), nil
}

// FindInvitation keeps the owner-only invitation route distinct from shared vault reads.
func (s *Service) FindInvitation(ctx context.Context, principal auth.Principal, vaultID ids.VaultID) (FindResp, error) {
	err := s.authorizeInvitationRead(ctx, principal)
	if err != nil {
		return FindResp{}, err
	}

	return s.Find(ctx, principal, vaultID)
}

func (s *Service) ListInvitations(
	ctx context.Context,
	principal auth.Principal,
	dto ListDTO,
) (ListAndCountResp, error) {
	err := s.authorizeInvitationRead(ctx, principal)
	if err != nil {
		return ListAndCountResp{}, err
	}

	dto.Filter = Filter{States: []string{string(vault.StateInvited)}}

	return s.ListAndCount(ctx, principal, dto)
}

func (s *Service) page(
	ctx context.Context,
	states []vault.State,
	pager paging.Pager[vault.OrderBy],
) ([]*vault.Vault, int64, error) {
	items, err := s.repo.SelectAll(ctx, pager.ToPagerSQL(), states...)
	if err != nil {
		return nil, 0, werr.Wrapf(err, "listing vaults")
	}
	total, err := s.repo.Count(ctx, states...)
	if err != nil {
		return nil, 0, werr.Wrapf(err, "counting vaults")
	}

	return items, total, nil
}

func (s *Service) authorize(ctx context.Context, principal auth.Principal) (audit.Actor, error) {
	actor, err := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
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

func (s *Service) authorizeInvitationRead(ctx context.Context, p auth.Principal) error {
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, p, auth.ActionManageNode, nil)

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
