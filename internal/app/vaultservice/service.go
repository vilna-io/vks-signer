package vaultservice

import (
	"context"
	"time"

	"github.com/gokern/null"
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
	invitations  InvitationStore
	accounts     VaultAccounts
	backups      BackupFacts
	respMapper   RespMapper
	now          func() time.Time
}

// Params is New's argument. It is a struct because ten positional parameters
// of port types is a call nobody can read, and a transposed pair of them would
// compile.
type Params struct {
	Authorizer   Authorizer
	Auditor      HumanAuditAppender
	DomainMapper DomainMapper
	Identity     Identity
	Manager      Manager
	Repo         Repository
	Invitations  InvitationStore
	Accounts     VaultAccounts
	BackupFacts  BackupFacts
	RespMapper   RespMapper
	Now          func() time.Time
}

// New composes management access. The authorizer and the human-attributing
// auditor are required: a decision with no one to ask or no one to name is
// refused at composition rather than at the first request. So are the
// invitation store, the accounts and the backup facts: a vault or an
// invitation read without them would have nothing to show where it stands
// or what it puts at risk.
func New(params Params) (*Service, error) {
	if params.Authorizer == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "authorizer is required")
	}
	if params.Auditor == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "human audit appender is required")
	}
	if params.Invitations == nil || params.Accounts == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "the invitation store and the accounts are required")
	}
	if params.BackupFacts == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "the backup facts are required")
	}

	return &Service{
		authorizer:   params.Authorizer,
		auditor:      params.Auditor,
		domainMapper: params.DomainMapper,
		identity:     params.Identity,
		manager:      params.Manager,
		repo:         params.Repo,
		invitations:  params.Invitations,
		accounts:     params.Accounts,
		backups:      params.BackupFacts,
		respMapper:   params.RespMapper,
		now:          params.Now,
	}, nil
}

// Find returns a vault or the public NotFound sentinel when no row exists. A
// vault this signer is only joining through a later version is not one of
// its vaults, and is not found either. The row and everything shown about
// where the vault stands now are read in one consistent read.
func (s *Service) Find(ctx context.Context, principal auth.Principal, vaultID ids.VaultID) (FindResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return FindResp{}, authorizationErr
	}

	var standing VaultStanding

	err := s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		memory, readErr := s.invitations.LoadMemory(ctx, vaultID)
		if readErr != nil {
			return werr.Wrapf(readErr, "getting vault")
		}

		if memory.Vault == nil || memory.Vault.State == vault.StateJoining {
			return werr.Wrapf(errorz.VaultNotFound, "this signer has no vault with that identifier")
		}

		standing, readErr = s.standing(ctx, memory)

		return readErr
	})
	if err != nil {
		return FindResp{}, werr.Wrapf(err, "reading the vault")
	}

	seated, err := s.seated(ctx, []VaultStanding{standing})
	if err != nil {
		return FindResp{}, err
	}

	return s.respMapper.ToOneResp(seated[0]), nil
}

// ListAndCount pages the collection and counts it inside one consistent-read
// transaction, so the items and the total agree.
//
// The filter is applied in the DATABASE, before the count and before the page.
// Paging the whole collection and dropping rows afterwards produced a page of
// unwanted vaults as zero items beside a total that counted them — an empty
// screen with work outstanding. Where each vault on the page stands now is
// read in the same transaction.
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
		standings []VaultStanding
		total     int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		var items []*vault.Vault

		items, total, err = s.page(ctx, state, pager)
		if err != nil {
			return err
		}

		standings, err = s.standings(ctx, items)

		return err
	})
	if err != nil {
		return ListAndCountResp{}, werr.Wrapf(err, "reading vault page")
	}

	standings, err = s.seated(ctx, standings)
	if err != nil {
		return ListAndCountResp{}, err
	}

	return s.respMapper.ToListAndCountResp(standings, pager.ToPagerParams(), total), nil
}

func (s *Service) standings(ctx context.Context, items []*vault.Vault) ([]VaultStanding, error) {
	standings := make([]VaultStanding, 0, len(items))

	for _, item := range items {
		memory, err := s.invitations.LoadMemory(ctx, item.VaultID)
		if err != nil {
			return nil, werr.Wrapf(err, "reading where a vault stands")
		}

		if memory.Vault == nil {
			return nil, werr.Wrapf(errorz.BackendFailure, "a listed vault has no row in the same read")
		}

		standing, err := s.standing(ctx, memory)
		if err != nil {
			return nil, err
		}

		standings = append(standings, standing)
	}

	return standings, nil
}

// standing is what a vault is shown from, as one consistent read holds it:
// its memory, and whether one of its later versions is open or accepted by
// the list's own rule.
func (s *Service) standing(ctx context.Context, memory vault.Memory) (VaultStanding, error) {
	open, err := s.invitations.CountInvitations(ctx, vault.InvitationQuery{
		Shown:        []vault.ShownState{vault.ShownStatePending, vault.ShownStateAccepted},
		InvitationID: null.Null[ids.InvitationID]{},
		VaultID:      null.From(memory.Vault.VaultID),
		Kind:         null.From(vault.InvitationKindReplacement),
		Now:          s.now(),
	})
	if err != nil {
		return VaultStanding{}, werr.Wrapf(err, "counting the vault's open later versions")
	}

	return VaultStanding{Memory: memory, OwnSeat: "", ReplacementOpen: open > 0}, nil
}

// seated sets this signer's own seat on every standing, read from this
// signer's identity once. A vault that names no seat of this signer is a
// storage fault, not a vault to show without one.
func (s *Service) seated(
	ctx context.Context, standings []VaultStanding,
) ([]VaultStanding, error) {
	if len(standings) == 0 {
		return standings, nil
	}

	self, err := s.identity.Metadata(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "reading this signer's identity")
	}

	for index := range standings {
		seat, ok := standings[index].Memory.OwnSeat(self.SignerID)
		if !ok {
			return nil, werr.Wrapf(errorz.BackendFailure, "the vault names no seat of this signer")
		}

		standings[index].OwnSeat = seat
	}

	return standings, nil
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
