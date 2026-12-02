package view

import (
	"time"

	"github.com/google/uuid"
)

type AuthSession struct {
	User                     AuthSessionUser
	ExpiresAt, IdleExpiresAt time.Time
	Flow                     AuthSessionFlow
}
type AuthSessionUser struct {
	UserID      uuid.UUID
	Login, Role string
}
type AuthSessionFlow struct {
	State, Policy               string
	CanChangeLogin, TOTPEnabled bool
	ActivationExpiresAt         *time.Time
}
type AuthIssuedSession struct {
	Token   string
	Session AuthSession
}
type AuthTOTPSetup struct {
	SetupID   uuid.UUID
	URI       string
	ExpiresAt time.Time
}

type AuthUser struct {
	UserID               uuid.UUID
	Login, Role, Status  string
	TOTPEnabled          bool
	CreatedAt, UpdatedAt time.Time
	ActivationExpiresAt  *time.Time
}
type AuthSettings struct{ TOTPPolicy string }
type AuthUsers struct {
	Items []AuthUser
	Pager Pager
}
type AuthCredentialsIssued struct {
	User              AuthUser
	TemporaryPassword string
	ExpiresAt         time.Time
}
