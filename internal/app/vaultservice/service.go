package vaultservice

import (
	"context"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

type Repository interface {
	Insert(ctx context.Context, value *vault.Vault) (bool, error)
	GetByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, error)
	GetByVaultHash(ctx context.Context, vaultHash string) (*vault.Vault, error)
	GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, error)
	UpdateDecision(ctx context.Context, value *vault.Vault) (int64, error)
	SelectAll(ctx context.Context, pager paging.PagerSQL, states ...vault.State) ([]*vault.Vault, error)
	Count(ctx context.Context, states ...vault.State) (int64, error)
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
	now          func() time.Time
}

func New(
	auditor AuditAppender,
	domainMapper DomainMapper,
	identity Identity,
	manager Manager,
	repo Repository,
	respMapper RespMapper,
	now func() time.Time,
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

func vaultOf(manifest artifacts.VaultManifest) *vault.Vault {
	//nolint:exhaustruct_v5 // a comparison shell: only the Manifest field is read.
	return &vault.Vault{Manifest: manifest}
}

// NewAuthenticated composes management access; New remains the worker's automatic-business constructor.
func NewAuthenticated(authorizer Authorizer,
	auditor AuditAppender,
	domainMapper DomainMapper,
	identity Identity,
	manager Manager,
	repo Repository,
	respMapper RespMapper,
	now func() time.Time,
) (*Service, error) {
	if authorizer == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "authorizer is required")
	}
	human, ok := auditor.(HumanAuditAppender)
	if !ok {
		return nil, werr.Wrapf(errorz.BackendFailure, "human audit appender is required")
	}
	value := New(auditor, domainMapper, identity, manager, repo, respMapper, now)
	value.authorizer = authorizer
	value.humanAuditor = human

	return value, nil
}

// Find returns a vault or the public NotFound sentinel when no row exists.
func (s *Service) Find(ctx context.Context, principal auth.Principal, vaultID ids.VaultID) (FindResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return FindResp{}, authorizationErr
	}
	value, err := s.repo.GetByVaultID(ctx, vaultID)
	if err != nil {
		return FindResp{}, werr.Wrapf(err, "getting vault")
	}

	if value == nil {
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

// persistManifest adopts one Hub-announced manifest, idempotently.
//
// A manifest this signer already holds is answered by the stored row before
// any gate runs: a Hub reconciliation pass re-announces every due vault, and
// a vault whose window has since closed is still this signer's vault — the
// row is the fact, and convergence is what the resend path reads.
//
// The gates below the find apply only to a manifest this signer has never
// stored, which is also the only path that can write.
func (s *Service) persistManifest(
	ctx context.Context,
	manifest artifacts.VaultManifest,
) (*vault.Vault, bool, error) {
	existing, err := s.findMatchingManifest(ctx, manifest)
	if err != nil || existing != nil {
		return existing, false, err
	}

	gateErr := s.gateManifest(ctx, manifest)
	if gateErr != nil {
		return nil, false, gateErr
	}

	now := s.now()
	candidate := vault.New(
		ids.VaultID(manifest.VaultID),
		manifest,
		now,
		time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(),
	)
	inserted, err := s.repo.Insert(ctx, candidate)
	if err != nil {
		return nil, false, werr.Wrapf(err, "inserting vault")
	}
	if inserted {
		return candidate.Clone(), true, nil
	}

	existing, err = s.findMatchingManifest(ctx, manifest)
	if err != nil {
		return nil, false, werr.Wrapf(err, "finding concurrently inserted vault manifest")
	}
	if existing == nil {
		return nil, false, werr.Wrapf(errorz.StorageFailure, "vault insert did not return a persisted manifest")
	}

	return existing, false, nil
}

// findMatchingManifest answers the vault a manifest's hash names, or nil.
// SameManifest is compared rather than trusted: the find is by hash, so a
// row that matches the hash but not the bytes would be a collision survivor
// rather than this vault, and the announce path classifies it as a conflict.
func (s *Service) findMatchingManifest(
	ctx context.Context,
	manifest artifacts.VaultManifest,
) (*vault.Vault, error) {
	existing, err := s.repo.GetByVaultHash(ctx, manifest.Hash())
	if err != nil {
		return nil, werr.Wrapf(err, "finding vault manifest")
	}
	if existing != nil && !existing.SameManifest(vaultOf(manifest)) {
		// workers/announcementresponder's Announce escape path (conflicting()) classifies
		// this refusal via errors.Is against errorz.VaultImmutableMismatch
		// to separate a conflict from a retryable fault.
		return nil, werr.Wrapf(
			errorz.VaultImmutableMismatch,
			"vault manifest hash conflicts with persisted immutable input",
		)
	}

	return existing.Clone(), nil
}

func (s *Service) authorize(ctx context.Context, principal auth.Principal) (audit.Actor, error) {
	actor, err := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
	if err != nil {
		return audit.Actor{}, werr.Wrapf(err, "authorizing business mutation")
	}

	return audit.Actor{UserID: actor.UserID, LoginSnapshot: actor.LoginSnapshot}, nil
}

func (s *Service) authorizeRead(ctx context.Context, p auth.Principal) error {
	if s.authorizer == nil {
		return werr.Wrap(errorz.BackendFailure)
	}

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
	if s.authorizer == nil {
		return werr.Wrap(errorz.BackendFailure)
	}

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
