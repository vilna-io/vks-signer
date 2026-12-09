package settingsservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// SettingsRepository is the settings singleton's storage seam. Get reports the
// never-named state as found == false, matching the pairing repository's own
// convention: an unnamed signer is a state, not a failure.
type SettingsRepository interface {
	Get(ctx context.Context) (*domainsettings.Settings, bool, error)
	SetName(ctx context.Context, name domainsettings.Name, now time.Time) error
	SetMaxAccounts(ctx context.Context, maxAccounts int, now time.Time) error
}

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
	now        func() time.Time
}

func New(
	authorizer Authorizer,
	manager Manager,
	repo SettingsRepository,
	respMapper RespMapper,
	now func() time.Time,
) (*Service, error) {
	if authorizer == nil || manager == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "management authorizer and manager are required")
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

// Update writes the fields the manager sent and only those, in one unit: a
// failure of the second write leaves nothing of the first, so the stored row is
// always one the manager asked for whole. Both fields are checked before
// either is written — a value the contract or the row's own CHECK would refuse
// must not touch the row, and the manager hears a 400 with a reason rather than
// a 500 from the constraint — the name first, as it has always been answered.
//
// The name is parsed by the domain's own constructor, and its row is what
// creates the singleton: pairing's precondition reads the row's existence, not
// its content. The ceiling is written to a named row; for a signer that was
// never named it is out of order and answered by the repository's own refusal
// rather than a silent no-op, so a caller cannot read "written nowhere" as
// success.
//
// What is returned is the stored row re-read after the writes, not the parsed
// input echoed back: the Hub half may have changed under the rename, and a
// manager acting on this answer needs the row, not their own request.
func (s *Service) Update(ctx context.Context, principal auth.Principal, dto UpdateDTO) (UpdateResp, error) {
	var response UpdateResp
	err := s.mutateAuthenticated(ctx, principal, func(ctx context.Context) error {
		var err error
		response, err = s.applyUpdate(ctx, dto)

		return err
	})

	return response, err
}

func (s *Service) applyUpdate(ctx context.Context, dto UpdateDTO) (OneResp, error) {
	name, err := s.validate(dto)
	if err != nil {
		return OneResp{}, err
	}

	if dto.Name.Valid {
		err = s.repo.SetName(ctx, name, s.now())
		if err != nil {
			return OneResp{}, werr.Wrapf(err, "setting the signer name")
		}
	}

	if dto.MaxAccounts.Valid {
		err = s.repo.SetMaxAccounts(ctx, dto.MaxAccounts.Val, s.now())
		if err != nil {
			return OneResp{}, werr.Wrapf(err, "setting max_accounts")
		}
	}

	return s.storedRow(ctx)
}

// validate refuses what either write would refuse, the name first, before
// anything is written, and returns the parsed name when one was sent.
func (s *Service) validate(dto UpdateDTO) (domainsettings.Name, error) {
	if !dto.Name.Valid && !dto.MaxAccounts.Valid {
		return "", werr.Wrapf(errorz.BackendFailure, "the settings update carries nothing to write")
	}

	var name domainsettings.Name

	if dto.Name.Valid {
		parsed, err := domainsettings.ParseName(dto.Name.Val)
		if err != nil {
			return "", werr.Wrapf(err, "parsing the signer name")
		}

		name = parsed
	}

	if dto.MaxAccounts.Valid {
		// The ceiling is all this change carries; the constructor refuses it as
		// it refuses a stored row, and the rest of the candidate is discarded.
		_, err := domainsettings.NewSettings(
			"", "", domainsettings.HubNameStatusUnknown, dto.MaxAccounts.Val, s.now(),
		)
		if err != nil {
			return "", werr.Wrapf(err, "validating max_accounts")
		}
	}

	return name, nil
}

// storedRow re-reads the singleton after a write. A missing row contradicts the
// successful write and is reported as a storage failure, not an empty response.
func (s *Service) storedRow(ctx context.Context) (OneResp, error) {
	stored, found, err := s.repo.Get(ctx)
	if err != nil {
		return OneResp{}, werr.Wrapf(err, "getting signer settings")
	}

	if !found {
		return OneResp{}, werr.Wrapf(errorz.StorageFailure, "the settings row vanished after the write")
	}

	return s.respMapper.ToOneResp(stored), nil
}

func (s *Service) mutateAuthenticated(
	ctx context.Context,
	principal auth.Principal,
	mutate func(context.Context) error,
) error {
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, principal, auth.ActionManageNode, nil)
		if authorizeErr != nil {
			return werr.Wrapf(authorizeErr, "authorizing settings mutation")
		}

		return mutate(ctx)
	})
	if err != nil {
		return werr.Wrapf(err, "mutating authorized settings")
	}

	return nil
}

func (s *Service) readProjection(ctx context.Context, principal auth.Principal, action auth.Action) (GetResp, error) {
	authorizationErr := s.authorizeRead(ctx, principal, action)
	if authorizationErr != nil {
		return GetResp{}, authorizationErr
	}
	stored, found, err := s.repo.Get(ctx)
	if err != nil {
		return GetResp{}, werr.Wrapf(err, "getting signer settings")
	}

	if !found {
		return s.respMapper.ToGetResp(nil), nil
	}

	return s.respMapper.ToGetResp(stored), nil
}

func (s *Service) authorizeRead(ctx context.Context, p auth.Principal, action auth.Action) error {
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, authorizeErr := s.authorizer.Authorize(ctx, p, action, nil)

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
