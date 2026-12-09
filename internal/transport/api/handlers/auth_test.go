package handlers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/transport/api/handlers"
	"github.com/vilna-io/vks-signer/internal/transport/api/middleware"
	"github.com/vilna-io/vks-signer/internal/view"
)

type authProjectionService struct {
	handlers.AuthService

	t         *testing.T
	principal auth.Principal
}

func newAuthParity(t *testing.T) (*handlers.Handler, context.Context) {
	t.Helper()
	_, principal, _ := authtest.NewRows(t, time.Now)

	return authenticatedHandler(t, &authProjectionService{t: t, principal: principal}, nil)
}

// authenticatedHandler builds a handler over service and returns it with the
// context the generated security hook leaves after a bearer was accepted.
func authenticatedHandler(
	t *testing.T,
	service handlers.AuthService,
	ownerActivated handlers.OwnerActivated,
) (*handlers.Handler, context.Context) {
	t.Helper()
	handler := handlers.NewHandler(handlers.Dependencies{Auth: service, OwnerActivated: ownerActivated})
	authenticatedContexts := make(chan context.Context, 1)
	var authenticationErr error
	middleware.CaptureActivity(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		authenticatedContext, err := handler.HandleAuth(
			r.Context(),
			oas.GetCurrentSessionOperation,
			oas.Auth{Token: "fixture-token"},
		)
		authenticationErr = err
		authenticatedContexts <- authenticatedContext
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	require.NoError(t, authenticationErr)

	return handler, <-authenticatedContexts
}

func parityConfirmation() oas.Confirmation {
	return oas.NewPasswordConfirmationConfirmation(
		oas.PasswordConfirmation{Kind: oas.PasswordConfirmationKindPassword, Password: "current-password"},
	)
}

func TestHandler_CreateSession(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.CreateSession(ctx, &oas.CreateSessionRequest{Login: "Owner", Password: "password"})
	require.NoError(t, err)
	result, ok := response.(*oas.SessionIssuedResponseHeaders)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "issued-token", result.Response.Item.Token)
}

func TestHandler_GetCurrentSession(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.GetCurrentSession(ctx, oas.GetCurrentSessionParams{})
	require.NoError(t, err)
	result, ok := response.(*oas.SessionResponse)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "Owner", string(result.Item.User.Login))
}

func TestHandler_DeleteCurrentSession(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.DeleteCurrentSession(ctx, oas.DeleteCurrentSessionParams{})
	require.NoError(t, err)
	result, ok := response.(*oas.DeleteCurrentSessionNoContent)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
}

func TestHandler_VerifyCurrentSessionTOTP(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.VerifyCurrentSessionTOTP(
		ctx,
		&oas.VerifyCurrentSessionTOTPRequest{Code: "123456"},
		oas.VerifyCurrentSessionTOTPParams{},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.SessionIssuedResponseHeaders)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "issued-token", result.Response.Item.Token)
}

func TestHandler_ActivateCurrentSession(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.ActivateCurrentSession(
		ctx,
		&oas.ActivateCurrentSessionRequest{Password: "new-password"},
		oas.ActivateCurrentSessionParams{},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.SessionIssuedResponseHeaders)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "issued-token", result.Response.Item.Token)
}

func TestHandler_CreateMeTOTPSetup(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.CreateMeTOTPSetup(ctx, oas.CreateMeTOTPSetupParams{})
	require.NoError(t, err)
	result, ok := response.(*oas.TOTPSetupResponseHeaders)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "otpauth", result.Response.Item.OtpauthURI.Scheme)
}

func TestHandler_ConfirmMeTOTPSetup(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.ConfirmMeTOTPSetup(
		ctx,
		&oas.ConfirmMeTOTPSetupRequest{SetupID: uuid.New(), Code: "123456"},
		oas.ConfirmMeTOTPSetupParams{},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.SessionIssuedResponseHeaders)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "issued-token", result.Response.Item.Token)
}

func TestHandler_ChangeMePassword(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.ChangeMePassword(
		ctx,
		&oas.ChangeMePasswordRequest{Password: "new-password", Confirmation: parityConfirmation()},
		oas.ChangeMePasswordParams{},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.ChangeMePasswordNoContent)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
}

func TestHandler_DisableMeTOTP(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.DisableMeTOTP(
		ctx,
		&oas.DisableMeTOTPRequest{Confirmation: parityConfirmation()},
		oas.DisableMeTOTPParams{},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.DisableMeTOTPNoContent)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
}

func TestHandler_ListUsers(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.ListUsers(ctx, oas.ListUsersParams{})
	require.NoError(t, err)
	result, ok := response.(*oas.ListUsersResponse)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Len(t, result.Items, 1)
	require.Equal(t, "Operator", string(result.Items[0].Login))
}

func TestHandler_GetUser(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.GetUser(ctx, oas.GetUserParams{UserID: uuid.New()})
	require.NoError(t, err)
	result, ok := response.(*oas.UserResponse)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "Operator", string(result.Item.Login))
}

func TestHandler_CreateUser(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.CreateUser(
		ctx,
		&oas.CreateUserRequest{Login: "Operator", Confirmation: parityConfirmation()},
		oas.CreateUserParams{},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.UserCredentialsIssuedResponseHeaders)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "temporary-password", result.Response.Item.Credentials.TemporaryPassword)
}

func TestHandler_ResetUserAccess(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.ResetUserAccess(
		ctx,
		&oas.ResetUserAccessRequest{Confirmation: parityConfirmation()},
		oas.ResetUserAccessParams{UserID: uuid.New()},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.UserCredentialsIssuedResponseHeaders)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, "temporary-password", result.Response.Item.Credentials.TemporaryPassword)
}

func TestHandler_DeleteUser(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.DeleteUser(
		ctx,
		&oas.DeleteUserRequest{Confirmation: parityConfirmation()},
		oas.DeleteUserParams{UserID: uuid.New()},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.DeleteUserNoContent)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
}

func TestHandler_GetAuthSettings(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.GetAuthSettings(ctx, oas.GetAuthSettingsParams{})
	require.NoError(t, err)
	result, ok := response.(*oas.AuthSettingsResponse)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, oas.TOTPPolicyOptional, result.Item.TotpPolicy)
}

func TestHandler_UpdateAuthSettings(t *testing.T) {
	t.Parallel()
	handler, ctx := newAuthParity(t)
	response, err := handler.UpdateAuthSettings(
		ctx,
		&oas.UpdateAuthSettingsRequest{TotpPolicy: oas.TOTPPolicyRequired},
		oas.UpdateAuthSettingsParams{},
	)
	require.NoError(t, err)
	result, ok := response.(*oas.AuthSettingsResponse)
	require.True(t, ok, "unexpected operation response")
	require.NotNil(t, result)
	require.Equal(t, oas.TOTPPolicyRequired, result.Item.TotpPolicy)
}

func (s *authProjectionService) Authenticate(context.Context, string, bool) (auth.Principal, error) {
	return s.principal, nil
}

func (s *authProjectionService) CreateSession(
	_ context.Context,
	dto authservice.CreateSessionDTO,
) (view.AuthIssuedSessionView, error) {
	require.Equal(s.t, "Owner", dto.Login)
	require.Equal(s.t, []byte("password"), dto.Password)

	return s.issued(), nil
}

func (s *authProjectionService) Current(_ context.Context, p auth.Principal) (view.AuthSessionView, error) {
	s.check(p)

	return s.issued().Session, nil
}

func (s *authProjectionService) Logout(_ context.Context, p auth.Principal) error {
	s.check(p)

	return nil
}

func (s *authProjectionService) VerifyTOTP(
	_ context.Context,
	p auth.Principal,
	code string,
) (view.AuthIssuedSessionView, error) {
	s.check(p)
	require.Equal(s.t, "123456", code)

	return s.issued(), nil
}

func (s *authProjectionService) Activate(
	_ context.Context,
	p auth.Principal,
	dto authservice.ActivateDTO,
) (view.AuthIssuedSessionView, error) {
	s.check(p)
	require.Equal(s.t, []byte("new-password"), dto.Password)

	return s.issued(), nil
}

func (s *authProjectionService) CreateTOTPSetup(_ context.Context, p auth.Principal) (view.AuthTOTPSetupView, error) {
	s.check(p)

	return view.AuthTOTPSetupView{
		SetupID:   uuid.New(),
		URI:       "otpauth://totp/Signer?secret=AAAAAAAA",
		ExpiresAt: time.Now().Add(time.Minute),
	}, nil
}

func (s *authProjectionService) ConfirmTOTPSetup(
	_ context.Context,
	p auth.Principal,
	dto authservice.ConfirmSetupDTO,
) (*view.AuthIssuedSessionView, error) {
	s.check(p)
	require.Equal(s.t, "123456", dto.Code)
	value := s.issued()

	return &value, nil
}

func (s *authProjectionService) ChangePassword(
	_ context.Context,
	p auth.Principal,
	dto authservice.ChangePasswordDTO,
) error {
	s.check(p)
	require.Equal(s.t, []byte("new-password"), dto.Password)
	require.Equal(s.t, auth.ConfirmationKindPassword, dto.Confirmation.Kind)

	return nil
}

func (s *authProjectionService) DisableTOTP(_ context.Context, p auth.Principal, confirmation auth.Confirmation) error {
	s.check(p)
	require.Equal(s.t, auth.ConfirmationKindPassword, confirmation.Kind)

	return nil
}

func (s *authProjectionService) ListUsers(
	_ context.Context,
	p auth.Principal,
	_ authservice.ListUsersDTO,
) (authservice.ListUsersResp, error) {
	s.check(p)

	return authservice.ListUsersResp{
		Items: []view.AuthUserView{s.user()},
		Pager: parityPager(s.t),
		Total: parityTotal,
	}, nil
}

func (s *authProjectionService) GetUser(_ context.Context, p auth.Principal, _ auth.UserID) (view.AuthUserView, error) {
	s.check(p)

	return s.user(), nil
}

func (s *authProjectionService) CreateUser(
	_ context.Context,
	p auth.Principal,
	dto authservice.CreateUserDTO,
) (view.AuthCredentialsIssuedView, error) {
	s.check(p)
	require.Equal(s.t, "Operator", dto.Login)

	return s.credentials(), nil
}

func (s *authProjectionService) ResetUser(
	_ context.Context,
	p auth.Principal,
	_ auth.UserID,
	_ auth.Confirmation,
) (view.AuthCredentialsIssuedView, error) {
	s.check(p)

	return s.credentials(), nil
}

func (s *authProjectionService) DeleteUser(
	_ context.Context,
	p auth.Principal,
	_ auth.UserID,
	_ auth.Confirmation,
) error {
	s.check(p)

	return nil
}

func (s *authProjectionService) GetSettings(_ context.Context, p auth.Principal) (view.AuthSettingsView, error) {
	s.check(p)

	return view.AuthSettingsView{TOTPPolicy: "optional"}, nil
}

func (s *authProjectionService) UpdatePolicy(
	_ context.Context,
	p auth.Principal,
	policy auth.Policy,
	_ *auth.Confirmation,
) (view.AuthSettingsView, error) {
	s.check(p)

	return view.AuthSettingsView{TOTPPolicy: string(policy)}, nil
}

func (s *authProjectionService) check(principal auth.Principal) {
	s.t.Helper()
	require.Equal(s.t, s.principal, principal)
}

func (s *authProjectionService) issued() view.AuthIssuedSessionView {
	return view.AuthIssuedSessionView{
		Token: "issued-token",
		Session: view.AuthSessionView{
			User:          view.AuthSessionUserView{UserID: s.principal.UserID().UUID(), Login: "Owner", Role: "owner"},
			ExpiresAt:     time.Now().Add(time.Hour),
			IdleExpiresAt: time.Now().Add(time.Minute),
			Flow:          view.AuthSessionFlowView{State: "authenticated", Policy: "optional", TOTPEnabled: true},
		},
	}
}

func (s *authProjectionService) credentials() view.AuthCredentialsIssuedView {
	return view.AuthCredentialsIssuedView{
		User:              s.user(),
		TemporaryPassword: "temporary-password",
		ExpiresAt:         time.Now().Add(time.Hour),
	}
}

func (s *authProjectionService) user() view.AuthUserView {
	return view.AuthUserView{
		UserID:      s.principal.UserID().UUID(),
		Login:       "Operator",
		Role:        "operator",
		Status:      "pending",
		TOTPEnabled: false,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
}
