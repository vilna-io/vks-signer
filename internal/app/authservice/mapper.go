package authservice

import (
	"time"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/view"
)

func projection(rows currentRows) view.AuthSessionView {
	flow := view.AuthSessionFlowView{
		State:               string(rows.session.State),
		TOTPEnabled:         rows.active != nil,
		Policy:              string(rows.settings.Policy),
		CanChangeLogin:      false,
		ActivationExpiresAt: null.Null[time.Time]{},
	}
	if rows.session.State == auth.SessionStateActivationRequired {
		flow.CanChangeLogin = rows.user.Role == auth.RoleOwner
		flow.ActivationExpiresAt = rows.user.TemporaryExpiresAt
	}

	return view.AuthSessionView{
		User: view.AuthSessionUserView{
			UserID: rows.user.ID.UUID(),
			Login:  rows.user.Login,
			Role:   string(rows.user.Role),
		},
		ExpiresAt:     rows.session.ExpiresAt,
		IdleExpiresAt: rows.session.IdleExpiresAt,
		Flow:          flow,
	}
}
