package authservice

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
)

type currentRows struct {
	settings auth.Settings
	user     auth.User
	session  auth.Session
	active   *auth.TOTP
}

// lockRows is also used by business authorization inside its caller's ambient Do.
// Every path takes settings, UUID-ordered users, then session before factor writes.
func (s *Service) lockRows(ctx context.Context, p auth.Principal, targets []auth.UserID) (currentRows, error) {
	return s.lockRowsWithSettings(ctx, p, targets, false)
}

func (s *Service) lockRowsWithSettings(
	ctx context.Context,
	p auth.Principal,
	targets []auth.UserID,
	exclusive bool,
) (currentRows, error) {
	settings, err := s.settings.LockSettings(ctx, exclusive)
	if err != nil {
		return currentRows{}, operationError("LockSettings", err)
	}
	userIDs := sortedUserIDs(p.UserID(), targets)
	users, err := s.users.LockUsers(ctx, userIDs)
	if err != nil {
		return currentRows{}, operationError("LockUsers", err)
	}
	user := findUser(users, p.UserID())
	session, found, err := s.sessions.LockSession(ctx, p.SessionID())
	if err != nil {
		return currentRows{}, operationError("LockSession", err)
	}
	if !found {
		return currentRows{}, auth.ErrUnauthorized
	}
	if !principalMatches(p, *session) || !validSession(*session, user, s.now()) {
		return currentRows{}, auth.ErrUnauthorized
	}
	active, found, err := s.totp.GetActiveTOTP(ctx, user.ID)
	if err != nil {
		return currentRows{}, operationError("GetActiveTOTP", err)
	}
	if !found && requiresFactor(session.State, settings.Policy) {
		return currentRows{}, auth.ErrUnauthorized
	}

	return currentRows{settings: settings, user: user, session: *session, active: active}, nil
}
func validSession(session auth.Session, user auth.User, now time.Time) bool {
	_, err := auth.NewPrincipal(session, user)
	if err != nil || !now.Before(session.ExpiresAt) || !now.Before(session.IdleExpiresAt) {
		return false
	}
	if user.State == auth.UserStatePending {
		return user.TemporaryExpiresAt.Valid && now.Before(user.TemporaryExpiresAt.Val)
	}

	return true
}
func (s *Service) runAuthorize(
	ctx context.Context,
	p auth.Principal,
	action auth.Action,
	targets []auth.UserID,
) (auth.Actor, error) {
	rows, err := s.lockRows(ctx, p, targets)
	if err != nil {
		return auth.Actor{}, err
	}
	if rows.session.State != auth.SessionStateAuthenticated || !action.IsValid() {
		return auth.Actor{}, auth.ErrForbidden
	}
	switch action {
	case auth.ActionReadWork, auth.ActionDecideTransaction, auth.ActionManageCredentials:
	case auth.ActionManageNode, auth.ActionManageUsers, auth.ActionReadAudit:
		if rows.user.Role != auth.RoleOwner {
			return auth.Actor{}, auth.ErrForbidden
		}
	default:

		return auth.Actor{}, auth.ErrForbidden
	}

	return auth.Actor{UserID: rows.user.ID, LoginSnapshot: rows.user.Login}, nil
}

func sortedUserIDs(caller auth.UserID, targets []auth.UserID) []auth.UserID {
	userIDs := append([]auth.UserID{caller}, targets...)
	slices.SortFunc(userIDs, func(a, b auth.UserID) int { return strings.Compare(a.String(), b.String()) })

	return slices.Compact(userIDs)
}
func findUser(users []auth.User, userID auth.UserID) auth.User {
	for _, user := range users {
		if user.ID == userID {
			return user
		}
	}
	var absent auth.User

	return absent
}

func requiresFactor(state auth.SessionState, policy auth.Policy) bool {
	return state == auth.SessionStateAuthenticated && policy == auth.PolicyRequired
}

func principalMatches(p auth.Principal, session auth.Session) bool {
	return p.State() == session.State && p.CredentialsVersion() == session.CredentialsVersion &&
		p.UserID() == session.UserID
}
