package handlers

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/view"
)

func (h *Handler) CreateSession(ctx context.Context, req *oas.CreateSessionRequest) (oas.CreateSessionRes, error) {
	value, err := h.auth.CreateSession(ctx, decode.ToCreateSession(req))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return issuedResponse(value)
}

func (h *Handler) GetCurrentSession(
	ctx context.Context,
	_ oas.GetCurrentSessionParams,
) (oas.GetCurrentSessionRes, error) {
	value, err := h.auth.Current(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}
	response, err := encode.ToSessionResponse(value)
	if err != nil {
		return nil, werr.Wrapf(err, "encoding the session")
	}

	return response, nil
}

func (h *Handler) DeleteCurrentSession(
	ctx context.Context,
	_ oas.DeleteCurrentSessionParams,
) (oas.DeleteCurrentSessionRes, error) {
	err := h.auth.Logout(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return &oas.DeleteCurrentSessionNoContent{}, nil
}

func (h *Handler) VerifyCurrentSessionTOTP(
	ctx context.Context,
	req *oas.VerifyCurrentSessionTOTPRequest,
	_ oas.VerifyCurrentSessionTOTPParams,
) (oas.VerifyCurrentSessionTOTPRes, error) {
	value, err := h.auth.VerifyTOTP(ctx, decode.Principal(ctx), string(req.Code))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return issuedResponse(value)
}

func (h *Handler) ActivateCurrentSession(
	ctx context.Context,
	req *oas.ActivateCurrentSessionRequest,
	_ oas.ActivateCurrentSessionParams,
) (oas.ActivateCurrentSessionRes, error) {
	value, err := h.auth.Activate(ctx, decode.Principal(ctx), decode.ToActivate(req))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return issuedResponse(value)
}

func (h *Handler) CreateMeTOTPSetup(
	ctx context.Context,
	_ oas.CreateMeTOTPSetupParams,
) (oas.CreateMeTOTPSetupRes, error) {
	value, err := h.auth.CreateTOTPSetup(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	response, err := encode.ToAuthSetup(value)
	if err != nil {
		return nil, werr.Wrapf(err, "encoding TOTP setup")
	}

	return response, nil
}

func (h *Handler) ConfirmMeTOTPSetup(
	ctx context.Context,
	req *oas.ConfirmMeTOTPSetupRequest,
	_ oas.ConfirmMeTOTPSetupParams,
) (oas.ConfirmMeTOTPSetupRes, error) {
	value, err := h.auth.ConfirmTOTPSetup(
		ctx,
		decode.Principal(ctx),
		decode.ToConfirmSetup(req),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}
	if value == nil {
		return &oas.ConfirmMeTOTPSetupNoContent{}, nil
	}

	return issuedResponse(*value)
}

func (h *Handler) ChangeMePassword(
	ctx context.Context,
	req *oas.ChangeMePasswordRequest,
	_ oas.ChangeMePasswordParams,
) (oas.ChangeMePasswordRes, error) {
	err := h.auth.ChangePassword(
		ctx,
		decode.Principal(ctx),
		decode.ToChangePassword(req),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return &oas.ChangeMePasswordNoContent{}, nil
}

func (h *Handler) DisableMeTOTP(
	ctx context.Context,
	req *oas.DisableMeTOTPRequest,
	_ oas.DisableMeTOTPParams,
) (oas.DisableMeTOTPRes, error) {
	err := h.auth.DisableTOTP(ctx, decode.Principal(ctx), decode.ToConfirmation(req.Confirmation))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return &oas.DisableMeTOTPNoContent{}, nil
}
func (h *Handler) ListUsers(ctx context.Context, params oas.ListUsersParams) (oas.ListUsersRes, error) {
	value, err := h.auth.ListUsers(ctx, decode.Principal(ctx), decode.ToListUsers(params))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return encode.ToUserList(value.Items, value.Pager, value.Total), nil
}
func (h *Handler) GetUser(ctx context.Context, params oas.GetUserParams) (oas.GetUserRes, error) {
	value, err := h.auth.GetUser(ctx, decode.Principal(ctx), ids.UserID(params.UserID))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return encode.ToUserResponse(value), nil
}

func (h *Handler) CreateUser(
	ctx context.Context,
	req *oas.CreateUserRequest,
	_ oas.CreateUserParams,
) (oas.CreateUserRes, error) {
	value, err := h.auth.CreateUser(
		ctx,
		decode.Principal(ctx),
		decode.ToCreateUser(req),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return encode.ToAuthCredentials(value), nil
}

func (h *Handler) ResetUserAccess(
	ctx context.Context,
	req *oas.ResetUserAccessRequest,
	params oas.ResetUserAccessParams,
) (oas.ResetUserAccessRes, error) {
	value, err := h.auth.ResetUser(
		ctx,
		decode.Principal(ctx),
		ids.UserID(params.UserID),
		decode.ToConfirmation(req.Confirmation),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return encode.ToAuthCredentials(value), nil
}

func (h *Handler) DeleteUser(
	ctx context.Context,
	req *oas.DeleteUserRequest,
	params oas.DeleteUserParams,
) (oas.DeleteUserRes, error) {
	err := h.auth.DeleteUser(
		ctx,
		decode.Principal(ctx),
		ids.UserID(params.UserID),
		decode.ToConfirmation(req.Confirmation),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return &oas.DeleteUserNoContent{}, nil
}
func (h *Handler) GetAuthSettings(ctx context.Context, _ oas.GetAuthSettingsParams) (oas.GetAuthSettingsRes, error) {
	value, err := h.auth.GetSettings(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return encode.ToAuthSettingsResponse(value), nil
}

func (h *Handler) UpdateAuthSettings(
	ctx context.Context,
	req *oas.UpdateAuthSettingsRequest,
	_ oas.UpdateAuthSettingsParams,
) (oas.UpdateAuthSettingsRes, error) {
	value, err := h.auth.UpdatePolicy(
		ctx,
		decode.Principal(ctx),
		auth.Policy(req.TotpPolicy),
		decode.ToOptionalConfirmation(req.Confirmation),
	)
	if err != nil {
		return nil, werr.Wrapf(err, "handling authentication operation")
	}

	return encode.ToAuthSettingsResponse(value), nil
}

func issuedResponse(value view.AuthIssuedSessionView) (*oas.SessionIssuedResponseHeaders, error) {
	response, err := encode.ToAuthIssued(value)
	if err != nil {
		return nil, werr.Wrapf(err, "encoding issued session")
	}

	return response, nil
}
