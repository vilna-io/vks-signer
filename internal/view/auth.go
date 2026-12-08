package view

import (
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
)

type AuthSessionView struct {
	User                     AuthSessionUserView
	ExpiresAt, IdleExpiresAt time.Time
	Flow                     AuthSessionFlowView
}
type AuthSessionUserView struct {
	UserID      uuid.UUID
	Login, Role string
}
type AuthSessionFlowView struct {
	State, Policy               string
	CanChangeLogin, TOTPEnabled bool
	ActivationExpiresAt         null.Null[time.Time]
}
type AuthIssuedSessionView struct {
	Token   string
	Session AuthSessionView
}
type AuthTOTPSetupView struct {
	SetupID   uuid.UUID
	URI       string
	ExpiresAt time.Time
}

type AuthUserView struct {
	UserID               uuid.UUID
	Login, Role, Status  string
	TOTPEnabled          bool
	CreatedAt, UpdatedAt time.Time
	ActivationExpiresAt  null.Null[time.Time]
}
type AuthSettingsView struct{ TOTPPolicy string }
type AuthUsersView struct {
	Items []AuthUserView
	Pager PagerView
}
type AuthCredentialsIssuedView struct {
	User              AuthUserView
	TemporaryPassword string
	ExpiresAt         time.Time
}
