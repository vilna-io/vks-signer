package account_service

import (
	"context"
	"fmt"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

// AccountRepository is the accounts table, read and admitted.
type AccountRepository interface {
	Create(ctx context.Context, value *account.Account, epoch *account.Epoch) (bool, error)
	GetByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, error)
	GetLockByAccountID(ctx context.Context, accountID ids.AccountID) (*account.Account, error)
	UpdateProjection(ctx context.Context, value *account.Account) (int64, error)
	SelectAll(ctx context.Context, pager paging.PagerSQL) ([]*account.Account, error)
	Count(ctx context.Context) (int64, error)
	// CountNonterminal is the signer-wide admission ceiling's read. Failed
	// accounts remain history but do not consume a live-account slot.
	CountNonterminal(ctx context.Context) (int64, error)
	// CountUnfinishedByVault is the one-key-generation-per-vault gate's read.
	// It is meaningful only under the admission's own lock, which is where
	// Admit calls it.
	CountUnfinishedByVault(ctx context.Context, vaultID ids.VaultID) (int64, error)
}

// CloseMaterials retires every pending share belonging to an account without
// opening or deleting sealed material.
type CloseMaterials interface {
	Abandon(ctx context.Context, accountID ids.AccountID, updatedAt time.Time) (int64, error)
}

// CloseEpochs terminates the account's open epoch with the Hub's reason.
type CloseEpochs interface {
	Close(ctx context.Context, accountID ids.AccountID, reason string, updatedAt time.Time) (int64, error)
}

// VaultReader resolves a vault hash to the vault row this signer holds. The
// admission gate needs exactly one read — the vault behind the manifest's
// hash — so the port carries exactly that.
type VaultReader interface {
	GetByVaultHash(ctx context.Context, vaultHash string) (*vault.Vault, error)
}

// SettingsReader reads the manager-owned singleton. Admit consumes one field
// of it, the ceiling, and refuses rather than guesses when it cannot read.
//
// GetForUpdate is the read admission makes, and it is a separate method rather
// than a flag because it is a separate CAPABILITY: it takes the singleton's
// row lock, which is what serialises every admission against every other one,
// and it may only be called inside a transaction.
type SettingsReader interface {
	Get(ctx context.Context) (*domainsettings.Settings, error)
	GetForUpdate(ctx context.Context) (*domainsettings.Settings, error)
}

// AuditAppender writes one link of the append-only chain inside the caller's
// transaction, exactly as the manager decision path does: an audit append
// that fails rolls the whole transition back. The one exception is the
// ceiling's refusal, recorded in its own transaction, separate from the one
// an admission commits — because a refused admission must still leave its
// evidence behind.
type AuditAppender interface {
	Append(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
	AppendIfLatestDiffers(
		ctx context.Context,
		subject audit.Subject,
		eventType audit.EventType,
		payloadHash string,
		occurredAt time.Time,
	) (*audit.Event, error)
}

// Clock is the wall clock this service reads. An admitted account's created
// instant is timed by it, so it is a seam rather than a call to time.Now
// buried in a branch no test can reach.
type Clock func() time.Time

type Manager interface {
	Do(ctx context.Context, fn func(ctx context.Context) error) error
	DoConsistentRead(ctx context.Context, fn func(ctx context.Context) error) error
}

type Service struct {
	authorizer  Authorizer
	manager     Manager
	accounts    AccountRepository
	vaults      VaultReader
	settings    SettingsReader
	auditor     AuditAppender
	materials   CloseMaterials
	epochs      CloseEpochs
	descriptors BackendDescriptors
	respMapper  RespMapper
	now         Clock
}

// Dependencies is Service's constructor argument. It is a struct because seven
// positional parameters of six port types is a call nobody can read, and a
// transposed pair of them would compile.
type Dependencies struct {
	Manager     Manager
	Accounts    AccountRepository
	Vaults      VaultReader
	Settings    SettingsReader
	Auditor     AuditAppender
	Materials   CloseMaterials
	Epochs      CloseEpochs
	Descriptors BackendDescriptors
	RespMapper  RespMapper
	Now         Clock
}

type Authorizer interface {
	Authorize(
		ctx context.Context,
		principal auth.Principal,
		action auth.Action,
		targets []auth.UserID,
	) (auth.Actor, error)
}

func New(deps Dependencies) *Service {
	return &Service{
		authorizer:  nil,
		manager:     deps.Manager,
		accounts:    deps.Accounts,
		vaults:      deps.Vaults,
		settings:    deps.Settings,
		auditor:     deps.Auditor,
		materials:   deps.Materials,
		epochs:      deps.Epochs,
		descriptors: deps.Descriptors,
		respMapper:  deps.RespMapper,
		now:         deps.Now,
	}
}

// NewAuthenticated composes management access; New remains the worker's automatic-business constructor.
func NewAuthenticated(authorizer Authorizer, deps Dependencies) (*Service, error) {
	if authorizer == nil {
		return nil, fmt.Errorf("authorizer is required: %w", errorz.BackendFailure)
	}
	value := New(deps)
	value.authorizer = authorizer

	return value, nil
}

// Find returns an account or the public NotFound sentinel when no row exists.
func (s *Service) Find(ctx context.Context, principal auth.Principal, accountID ids.AccountID) (FindResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal)
	if authorizationErr != nil {
		return FindResp{}, authorizationErr
	}
	value, err := s.accounts.GetByAccountID(ctx, accountID)
	if err != nil {
		return FindResp{}, fmt.Errorf("getting account: %w", err)
	}

	if value == nil {
		return FindResp{}, fmt.Errorf(
			"this signer has no account with that identifier: %w", errorz.AccountNotFound)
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
		return ListAndCountResp{}, fmt.Errorf("validating account pagination: %w", err)
	}

	var (
		items []*account.Account
		total int64
	)

	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		items, err = s.accounts.SelectAll(ctx, pager.ToPagerSQL())
		if err != nil {
			return fmt.Errorf("listing accounts: %w", err)
		}

		total, err = s.accounts.Count(ctx)
		if err != nil {
			return fmt.Errorf("counting accounts: %w", err)
		}

		return nil
	})
	if err != nil {
		return ListAndCountResp{}, fmt.Errorf("reading account page: %w", err)
	}

	return s.respMapper.ToListAndCountResp(items, pager.ToPagerParams(), total), nil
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
