package encode

import (
	"errors"
	"net/url"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/view"
)

var errInvalidAuthProjection = errors.New("invalid authentication projection")

func ToAuthSession(v view.AuthSessionView) (oas.Session, error) {
	var flow oas.SessionFlow
	policy := oas.TOTPPolicy(v.Flow.Policy)
	switch v.Flow.State {
	case "activation_required":
		if !v.Flow.ActivationExpiresAt.Valid {
			return oas.Session{}, werr.Wrap(errInvalidAuthProjection)
		}
		flow = oas.NewActivationRequiredSessionFlowSessionFlow(
			oas.ActivationRequiredSessionFlow{
				State:               oas.ActivationRequiredSessionFlowStateActivationRequired,
				TotpPolicy:          policy,
				CanChangeLogin:      v.Flow.CanChangeLogin,
				ActivationExpiresAt: v.Flow.ActivationExpiresAt.Val,
			},
		)
	case "totp_required":
		flow = oas.NewTOTPRequiredSessionFlowSessionFlow(
			oas.TOTPRequiredSessionFlow{State: oas.TOTPRequiredSessionFlowStateTotpRequired},
		)
	case "totp_setup_required":
		flow = oas.NewTOTPSetupRequiredSessionFlowSessionFlow(
			oas.TOTPSetupRequiredSessionFlow{
				State:      oas.TOTPSetupRequiredSessionFlowStateTotpSetupRequired,
				TotpPolicy: policy,
			},
		)
	case "authenticated":
		flow = oas.NewAuthenticatedSessionFlowSessionFlow(
			oas.AuthenticatedSessionFlow{
				State:       oas.AuthenticatedSessionFlowStateAuthenticated,
				TotpPolicy:  policy,
				TotpEnabled: v.Flow.TOTPEnabled,
			},
		)
	default:
		return oas.Session{}, werr.Wrap(errInvalidAuthProjection)
	}

	return oas.Session{
		User: oas.SessionUser{
			UserID: v.User.UserID,
			Login:  oas.Login(v.User.Login),
			Role:   oas.UserRole(v.User.Role),
		},
		ExpiresAt:     v.ExpiresAt,
		IdleExpiresAt: v.IdleExpiresAt,
		Flow:          flow,
	}, nil
}

func ToAuthIssued(v view.AuthIssuedSessionView) (*oas.SessionIssuedResponseHeaders, error) {
	session, err := ToAuthSession(v.Session)
	if err != nil {
		return nil, err
	}

	return &oas.SessionIssuedResponseHeaders{
		CacheControl: oas.IssuanceCacheControlNoStore,
		Response:     oas.SessionIssuedResponse{Item: oas.SessionIssued{Token: v.Token, Session: session}},
	}, nil
}
func ToAuthUser(v view.AuthUserView) oas.User {
	var expiry oas.OptDateTime
	if v.ActivationExpiresAt.Valid {
		expiry = oas.NewOptDateTime(v.ActivationExpiresAt.Val)
	}

	return oas.User{
		UserID:              v.UserID,
		Login:               oas.Login(v.Login),
		Role:                oas.UserRole(v.Role),
		Status:              oas.UserStatus(v.Status),
		TotpEnabled:         v.TOTPEnabled,
		CreatedAt:           v.CreatedAt,
		UpdatedAt:           v.UpdatedAt,
		ActivationExpiresAt: expiry,
	}
}
func ToAuthCredentials(v view.AuthCredentialsIssuedView) *oas.UserCredentialsIssuedResponseHeaders {
	return &oas.UserCredentialsIssuedResponseHeaders{
		CacheControl: oas.IssuanceCacheControlNoStore,
		Response: oas.UserCredentialsIssuedResponse{
			Item: oas.UserCredentialsIssued{
				User:        ToAuthUser(v.User),
				Credentials: oas.TemporaryCredentials{TemporaryPassword: v.TemporaryPassword, ExpiresAt: v.ExpiresAt},
			},
		},
	}
}
func ToAuthSetup(v view.AuthTOTPSetupView) (*oas.TOTPSetupResponseHeaders, error) {
	uri, err := url.Parse(v.URI)
	if err != nil {
		return nil, werr.Wrap(errInvalidAuthProjection)
	}

	return &oas.TOTPSetupResponseHeaders{
		CacheControl: oas.IssuanceCacheControlNoStore,
		Response: oas.TOTPSetupResponse{
			Item: oas.TOTPSetup{SetupID: v.SetupID, OtpauthURI: *uri, ExpiresAt: v.ExpiresAt},
		},
	}, nil
}

// ToSessionResponse renders the caller's own session.
func ToSessionResponse(v view.AuthSessionView) (*oas.SessionResponse, error) {
	session, err := ToAuthSession(v)
	if err != nil {
		return nil, err
	}

	return &oas.SessionResponse{Item: session}, nil
}

// ToUserResponse renders one user.
func ToUserResponse(v view.AuthUserView) *oas.UserResponse {
	return &oas.UserResponse{Item: ToAuthUser(v)}
}

// ToUserList renders one page of users with the resolved page it came from.
func ToUserList(items []view.AuthUserView, pager paging.PagerParams, total int) *oas.ListUsersResponse {
	users := make([]oas.User, 0, len(items))
	for _, user := range items {
		users = append(users, ToAuthUser(user))
	}

	return &oas.ListUsersResponse{Items: users, Pager: ToPager(pager, total)}
}

// ToAuthSettingsResponse renders the authentication policy.
func ToAuthSettingsResponse(v view.AuthSettingsView) *oas.AuthSettingsResponse {
	return &oas.AuthSettingsResponse{Item: oas.AuthSettings{TotpPolicy: oas.TOTPPolicy(v.TOTPPolicy)}}
}
