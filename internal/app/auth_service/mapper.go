package auth_service

import (
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/view"
)

func projection(rows currentRows) view.AuthSession {
	flow := view.AuthSessionFlow{
		State:               string(rows.session.State),
		TOTPEnabled:         rows.active != nil,
		Policy:              string(rows.settings.Policy),
		CanChangeLogin:      false,
		ActivationExpiresAt: nil,
	}
	if rows.session.State == auth.SessionActivationRequired {
		flow.CanChangeLogin = rows.user.Role == auth.RoleOwner
		flow.ActivationExpiresAt = rows.user.TemporaryExpiresAt
	}

	return view.AuthSession{
		User: view.AuthSessionUser{
			UserID: rows.user.ID.UUID(),
			Login:  rows.user.Login,
			Role:   string(rows.user.Role),
		},
		ExpiresAt:     rows.session.ExpiresAt,
		IdleExpiresAt: rows.session.IdleExpiresAt,
		Flow:          flow,
	}
}
