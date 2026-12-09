package authservice

import (
	"context"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The methods below are the use-case boundary. Each one runs its operation and
// answers with the public classification of what it refused (public.go), so
// transport reads a public error and never maps a domain sentinel itself.

func (s *Service) Authorize(
	ctx context.Context,
	p auth.Principal,
	action auth.Action,
	targets []auth.UserID,
) (auth.Actor, error) {
	value, err := s.runAuthorize(ctx, p, action, targets)
	if err != nil {
		return auth.Actor{}, publicError(err)
	}

	return value, nil
}

func (s *Service) CreateSession(ctx context.Context, dto CreateSessionDTO) (view.AuthIssuedSessionView, error) {
	value, err := s.runCreateSession(ctx, dto)
	if err != nil {
		return view.AuthIssuedSessionView{}, publicError(err)
	}

	return value, nil
}

func (s *Service) Current(ctx context.Context, p auth.Principal) (view.AuthSessionView, error) {
	value, err := s.runCurrent(ctx, p)
	if err != nil {
		return view.AuthSessionView{}, publicError(err)
	}

	return value, nil
}

func (s *Service) Logout(ctx context.Context, p auth.Principal) error {
	return publicError(s.runLogout(ctx, p))
}

func (s *Service) VerifyTOTP(ctx context.Context, p auth.Principal, code string) (view.AuthIssuedSessionView, error) {
	value, err := s.runVerifyTOTP(ctx, p, code)
	if err != nil {
		return view.AuthIssuedSessionView{}, publicError(err)
	}

	return value, nil
}

// Activate completes the activation of the caller's own account. After the
// commit, an owner's activation is announced through the injected port, once
// and only on success.
func (s *Service) Activate(
	ctx context.Context,
	p auth.Principal,
	dto ActivateDTO,
) (view.AuthIssuedSessionView, error) {
	issued, err := s.runActivate(ctx, p, dto)
	if err != nil {
		return view.AuthIssuedSessionView{}, publicError(err)
	}

	if s.ownerActivated != nil && p.Role() == auth.RoleOwner {
		s.ownerActivated(p.UserID(), p.CredentialsVersion())
	}

	return issued, nil
}

func (s *Service) CreateTOTPSetup(ctx context.Context, p auth.Principal) (view.AuthTOTPSetupView, error) {
	value, err := s.runCreateTOTPSetup(ctx, p)
	if err != nil {
		return view.AuthTOTPSetupView{}, publicError(err)
	}

	return value, nil
}

func (s *Service) ConfirmTOTPSetup(
	ctx context.Context,
	p auth.Principal,
	dto ConfirmSetupDTO,
) (*view.AuthIssuedSessionView, error) {
	value, err := s.runConfirmTOTPSetup(ctx, p, dto)
	if err != nil {
		return nil, publicError(err)
	}

	return value, nil
}

func (s *Service) ChangePassword(ctx context.Context, p auth.Principal, dto ChangePasswordDTO) error {
	return publicError(s.runChangePassword(ctx, p, dto))
}

func (s *Service) DisableTOTP(ctx context.Context, p auth.Principal, confirmation auth.Confirmation) error {
	return publicError(s.runDisableTOTP(ctx, p, confirmation))
}

func (s *Service) ListUsers(ctx context.Context, p auth.Principal, dto ListUsersDTO) (ListUsersResp, error) {
	value, err := s.runListUsers(ctx, p, dto)
	if err != nil {
		return ListUsersResp{}, publicError(err)
	}

	return value, nil
}

func (s *Service) GetUser(ctx context.Context, p auth.Principal, id auth.UserID) (view.AuthUserView, error) {
	value, err := s.runGetUser(ctx, p, id)
	if err != nil {
		return view.AuthUserView{}, publicError(err)
	}

	return value, nil
}

func (s *Service) CreateUser(
	ctx context.Context,
	p auth.Principal,
	dto CreateUserDTO,
) (view.AuthCredentialsIssuedView, error) {
	value, err := s.runCreateUser(ctx, p, dto)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, publicError(err)
	}

	return value, nil
}

func (s *Service) ResetUser(
	ctx context.Context,
	p auth.Principal,
	id auth.UserID,
	confirmation auth.Confirmation,
) (view.AuthCredentialsIssuedView, error) {
	value, err := s.runResetUser(ctx, p, id, confirmation)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, userOperationError(err)
	}

	return value, nil
}

func (s *Service) DeleteUser(
	ctx context.Context,
	p auth.Principal,
	id auth.UserID,
	confirmation auth.Confirmation,
) error {
	return userOperationError(s.runDeleteUser(ctx, p, id, confirmation))
}

func (s *Service) GetSettings(ctx context.Context, p auth.Principal) (view.AuthSettingsView, error) {
	value, err := s.runGetSettings(ctx, p)
	if err != nil {
		return view.AuthSettingsView{}, publicError(err)
	}

	return value, nil
}

func (s *Service) UpdatePolicy(
	ctx context.Context,
	p auth.Principal,
	policy auth.Policy,
	confirmation *auth.Confirmation,
) (view.AuthSettingsView, error) {
	value, err := s.runUpdatePolicy(ctx, p, policy, confirmation)
	if err != nil {
		return view.AuthSettingsView{}, publicError(err)
	}

	return value, nil
}

func (s *Service) Authenticate(ctx context.Context, token string, activity bool) (auth.Principal, error) {
	principal, err := s.runAuthenticate(ctx, token, activity)
	if err != nil {
		return auth.Principal{}, publicError(err)
	}

	return principal, nil
}
