package settings_service

import (
	"context"
	"fmt"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// SettingsRepository is the settings singleton's storage seam. Get reports the
// never-named state as (nil, nil), matching the pairing repository's own
// convention: an unnamed signer is a state, not a failure.
type SettingsRepository interface {
	Get(ctx context.Context) (*domainsettings.Settings, error)
	SetName(ctx context.Context, name domainsettings.Name, now time.Time) error
	SetMaxAccounts(ctx context.Context, maxAccounts int, now time.Time) error
}

// Clock is the wall clock this service reads. The row's updated_at comes from
// it, which a test needs to control for the same reason production needs it
// honest: a rename that did not advance the timestamp would read as a no-op.
type Clock func() time.Time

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

// Service owns the manager's half of the settings singleton: the name this
// signer announces to a Hub. The Hub's half of the same row belongs to the
// signer process and never crosses this boundary.
type Service struct {
	manager    Manager
	authorizer Authorizer
	repo       SettingsRepository
	respMapper RespMapper
	now        Clock
}

func New(
	authorizer Authorizer,
	manager Manager,
	repo SettingsRepository,
	respMapper RespMapper,
	now Clock,
) (*Service, error) {
	if authorizer == nil || manager == nil {
		return nil, fmt.Errorf("management authorizer and manager are required: %w", errorz.BackendFailure)
	}

	return &Service{manager: manager, authorizer: authorizer, repo: repo, respMapper: respMapper, now: now}, nil
}

// Get returns the settings singleton, or a nil Item while this signer has
// never been written to.
//
// It keeps its own verb rather than becoming Find. Find is the by-id lookup
// whose miss is an error the caller must answer; this is a singleton state
// read, and "never named" is a state two callers read differently — the
// resource says 404, beginning a pairing says signer.name_required. Turning it
// into a sentinel would make one of them unwrap a failure to see a state.
func (s *Service) Get(ctx context.Context, principal auth.Principal) (GetResp, error) {
	return s.readProjection(ctx, principal, auth.ActionManageNode)
}

// Status returns only the names exposed in node status.
func (s *Service) Status(ctx context.Context, principal auth.Principal) (StatusResp, error) {
	found, err := s.readProjection(ctx, principal, auth.ActionReadWork)
	if err != nil {
		return StatusResp{}, err
	}
	if found.Item == nil {
		return StatusResp{Name: "", HubName: "", HubNameStatus: "unknown"}, nil
	}

	return StatusResp{Name: found.Item.Name, HubName: found.Item.HubName, HubNameStatus: found.Item.HubNameStatus}, nil
}

func (s *Service) SetNameAuthenticated(ctx context.Context, principal auth.Principal, raw string) (SetNameResp, error) {
	var response SetNameResp
	err := s.mutateAuthenticated(ctx, principal, func(ctx context.Context) error {
		var err error
		response, err = s.setName(ctx, raw)

		return err
	})

	return response, err
}

func (s *Service) SetMaxAccountsAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	maxAccounts int,
) (SetMaxAccountsResp, error) {
	var response SetMaxAccountsResp
	err := s.mutateAuthenticated(ctx, principal, func(ctx context.Context) error {
		var err error
		response, err = s.setMaxAccounts(ctx, maxAccounts)

		return err
	})

	return response, err
}

// SetName parses the raw name and upserts it. The parse happens before any
// write is attempted: a name the contract refuses must not create the row,
// because the row's existence — not its content — is what pairing's
// precondition reads.
//
// What is returned is the stored row re-read after the write, not the parsed
// input echoed back: the Hub half may have changed under the rename, and a
// manager acting on this answer needs the row, not their own request.
//
// storedRow rejects a missing row after a successful write.
func (s *Service) setName(ctx context.Context, raw string) (SetNameResp, error) {
	name, err := domainsettings.ParseName(raw)
	if err != nil {
		return SetNameResp{}, fmt.Errorf("parsing the signer name: %w", err)
	}

	err = s.repo.SetName(ctx, name, s.now())
	if err != nil {
		return SetNameResp{}, fmt.Errorf("setting the signer name: %w", err)
	}

	return s.storedRow(ctx)
}

// SetMaxAccounts validates the ceiling and writes it to the named row. The
// bounds are checked before any write is attempted, for the same reason
// SetName parses first: a value the row's own CHECK would refuse must not
// touch the row, and the manager hears a 400 with a reason rather than a 500
// from the constraint.
//
// The row itself is not created here. The naming PUT is what creates it, and
// a ceiling for a signer that was never named is out of order — answered by
// the repository's own refusal rather than a silent no-op, so a caller cannot
// read "written nowhere" as success. Like SetName, what returns is the stored
// row re-read after the write.
func (s *Service) setMaxAccounts(ctx context.Context, maxAccounts int) (SetMaxAccountsResp, error) {
	//nolint:exhaustruct_v5 // a validation shell: Validate reads the ceiling, and the ceiling is all this change carries.
	candidate := domainsettings.Settings{MaxAccounts: maxAccounts}

	err := candidate.Validate()
	if err != nil {
		return SetMaxAccountsResp{}, fmt.Errorf("validating max_accounts: %w", err)
	}

	err = s.repo.SetMaxAccounts(ctx, maxAccounts, s.now())
	if err != nil {
		return SetMaxAccountsResp{}, fmt.Errorf("setting max_accounts: %w", err)
	}

	return s.storedRow(ctx)
}

// storedRow re-reads the singleton after a write. A missing row contradicts the
// successful write and is reported as a storage failure, not an empty response.
func (s *Service) storedRow(ctx context.Context) (OneResp, error) {
	found, err := s.repo.Get(ctx)
	if err != nil {
		return OneResp{}, fmt.Errorf("getting signer settings: %w", err)
	}

	if found == nil {
		return OneResp{}, fmt.Errorf("the settings row vanished after the write: %w", errorz.StorageFailure)
	}

	return s.respMapper.ToOneResp(found), nil
}

func (s *Service) mutateAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	mutate func(context.Context) error,
) error {
	if s.authorizer == nil || s.manager == nil {
		return fmt.Errorf("authenticated settings require configuration: %w", errorz.BackendFailure)
	}

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
		if authorizeErr != nil {
			return fmt.Errorf("authorizing settings mutation: %w", authorizeErr)
		}

		return mutate(ctx)
	})
	if err != nil {
		return fmt.Errorf("mutating authorized settings: %w", err)
	}

	return nil
}

func (s *Service) readProjection(ctx context.Context, principal auth.Principal, action auth.Action) (GetResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal, action)
	if authorizationErr != nil {
		return GetResp{}, authorizationErr
	}
	found, err := s.repo.Get(ctx)
	if err != nil {
		return GetResp{}, fmt.Errorf("getting signer settings: %w", err)
	}

	return s.respMapper.ToGetResp(found), nil
}

func (s *Service) authorizeRead(ctx context.Context, p auth.Principal, action auth.Action) error {
	if s.authorizer == nil {
		return errorz.BackendFailure
	}

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, p, action, nil)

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
