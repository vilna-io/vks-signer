package authservice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/view"
)

func (s *Service) runCreateSession(ctx context.Context, dto CreateSessionDTO) (view.AuthIssuedSessionView, error) {
	validationErr := s.config.Validate()
	if validationErr != nil {
		return view.AuthIssuedSessionView{}, validationErr
	}
	login, err := auth.NormalizeLogin(dto.Login)
	if err != nil {
		return view.AuthIssuedSessionView{}, auth.ErrUnauthorized
	}
	err = auth.ValidatePasswordInput(dto.Password)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("ValidatePasswordInput", err)
	}
	snapshot, found, err := s.users.GetUserByLogin(ctx, login)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("GetUserByLogin", err)
	}
	if !found || snapshot.State == auth.UserStateDeleted {
		err = s.hasher.VerifyDummy(ctx, dto.Password)
		if err != nil {
			return view.AuthIssuedSessionView{}, operationError("VerifyDummy", err)
		}

		return view.AuthIssuedSessionView{}, auth.ErrUnauthorized
	}
	ok, err := s.hasher.Verify(ctx, snapshot.PasswordPHC, dto.Password)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("Verify", err)
	}
	if !ok {
		return view.AuthIssuedSessionView{}, auth.ErrUnauthorized
	}
	var result view.AuthIssuedSessionView
	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		result, txErr = s.completeLogin(ctx, *snapshot)

		return txErr
	})

	return result, operationError("Do", err)
}
func sameCredentials(a, b auth.User) bool {
	return a.ID == b.ID && a.CredentialsVersion == b.CredentialsVersion && a.PasswordPHC == b.PasswordPHC &&
		a.State == b.State
}

func (s *Service) issue(
	ctx context.Context,
	rows currentRows,
	state auth.SessionState,
	now time.Time,
) (view.AuthIssuedSessionView, error) {
	raw := make([]byte, tokenBytes)
	_, err := rand.Read(raw)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("Read", err)
	}
	defer clear(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	id := ids.NewSessionID()
	expiry := now.Add(s.config.SessionTTL)
	idle := minTime(now.Add(s.config.SessionIdleTTL), expiry)
	if state != auth.SessionStateAuthenticated {
		expiry = now.Add(s.config.LimitedSessionTTL)
		if rows.user.State == auth.UserStatePending && rows.user.TemporaryExpiresAt.Valid {
			expiry = minTime(expiry, rows.user.TemporaryExpiresAt.Val)
		}
		idle = expiry
	}
	rows.session, err = auth.NewSession(auth.SessionParams{
		ID:                 id,
		UserID:             rows.user.ID,
		TokenVerifier:      sha256.Sum256([]byte(token)),
		State:              state,
		CredentialsVersion: rows.user.CredentialsVersion,
		ExpiresAt:          expiry,
		IdleExpiresAt:      idle,
	}, now)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("NewSession", err)
	}
	err = s.sessions.InsertSession(ctx, rows.session)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("InsertSession", err)
	}

	return view.AuthIssuedSessionView{Token: token, Session: projection(rows)}, nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}

	return b
}

//nolint:revive // activity is the fixed request-activity contract; renewal stays within this guarded transaction.
func (s *Service) runAuthenticate(ctx context.Context, token string, activity bool) (auth.Principal, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != tokenBytes {
		return auth.Principal{}, auth.ErrUnauthorized
	}
	clear(raw)
	session, found, err := s.sessions.GetSessionByVerifier(ctx, sha256.Sum256([]byte(token)))
	if err != nil {
		return auth.Principal{}, operationError("GetSessionByVerifier", err)
	}
	if !found {
		return auth.Principal{}, auth.ErrUnauthorized
	}
	user, found, err := s.users.GetUser(ctx, session.UserID)
	if err != nil {
		return auth.Principal{}, operationError("GetUser", err)
	}
	if !found {
		return auth.Principal{}, auth.ErrUnauthorized
	}
	p, err := auth.NewPrincipal(*session, *user)
	if err != nil {
		return auth.Principal{}, operationError("NewPrincipal", err)
	}
	idleExtension := time.Duration(0)
	if activity {
		idleExtension = s.config.SessionIdleTTL
	}
	var result auth.Principal
	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		result, txErr = s.authenticateLocked(ctx, p, idleExtension)

		return txErr
	})

	return result, operationError("Do", err)
}
func (s *Service) runCurrent(ctx context.Context, p auth.Principal) (view.AuthSessionView, error) {
	var result view.AuthSessionView
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		rows, err := s.lockRows(ctx, p, nil)
		if err != nil {
			return err
		}
		result = projection(rows)

		return nil
	})

	return result, operationError("Do", err)
}
func (s *Service) runLogout(ctx context.Context, p auth.Principal) error {
	return operationError("Do", s.manager.Do(ctx, func(ctx context.Context) error {
		_, err := s.lockRows(ctx, p, nil)
		if err != nil {
			return err
		}

		return operationError("DeleteSession", s.sessions.DeleteSession(ctx, p.SessionID()))
	}))
}

func (s *Service) runVerifyTOTP(
	ctx context.Context,
	p auth.Principal,
	code string,
) (view.AuthIssuedSessionView, error) {
	var result view.AuthIssuedSessionView
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		rows, err := s.lockRows(ctx, p, nil)
		if err != nil {
			return err
		}
		if rows.session.State != auth.SessionStateTOTPRequired {
			return auth.ErrStateConflict
		}
		if rows.active == nil {
			return auth.ErrUnauthorized
		}
		err = s.consume(ctx, *rows.active, code, s.now())
		if err != nil {
			return err
		}
		err = s.sessions.DeleteSession(ctx, rows.session.ID)
		if err != nil {
			return operationError("DeleteSession", err)
		}
		result, err = s.issue(ctx, rows, auth.SessionStateAuthenticated, s.now())

		return err
	})

	return result, operationError("Do", err)
}

func (s *Service) completeLogin(ctx context.Context, snapshot auth.User) (view.AuthIssuedSessionView, error) {
	settings, err := s.settings.LockSettings(ctx, false)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("LockSettings", err)
	}
	users, err := s.users.LockUsers(ctx, []auth.UserID{snapshot.ID})
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("LockUsers", err)
	}
	if len(users) != 1 || !sameCredentials(users[0], snapshot) {
		return view.AuthIssuedSessionView{}, auth.ErrUnauthorized
	}
	user := users[0]
	now := s.now()
	if !loginAllowed(user, now) {
		return view.AuthIssuedSessionView{}, auth.ErrUnauthorized
	}
	active, err := s.activeFactor(ctx, user.ID)
	if err != nil {
		return view.AuthIssuedSessionView{}, err
	}
	state := loginState(user, active, settings.Policy)
	var emptySession auth.Session
	result, err := s.issue(
		ctx,
		currentRows{settings: settings, user: user, active: active, session: emptySession},
		state,
		now,
	)
	if err != nil {
		return view.AuthIssuedSessionView{}, err
	}

	err = s.sessions.CleanupExpired(ctx, now, cleanupBatchSize)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("CleanupExpired", err)
	}

	return result, nil
}

func (s *Service) authenticateLocked(
	ctx context.Context,
	p auth.Principal,
	idleExtension time.Duration,
) (auth.Principal, error) {
	rows, err := s.lockRows(ctx, p, nil)
	if err != nil {
		return auth.Principal{}, err
	}
	now := s.now()
	if idleExtension > 0 && rows.session.State == auth.SessionStateAuthenticated {
		idle := minTime(now.Add(idleExtension), rows.session.ExpiresAt)
		err = s.sessions.TouchSession(ctx, rows.session.ID, rows.user.CredentialsVersion, now, idle)
		if err != nil {
			return auth.Principal{}, operationError("TouchSession", err)
		}
	}
	result, err := auth.NewPrincipal(rows.session, rows.user)
	if err != nil {
		return auth.Principal{}, operationError("NewPrincipal", err)
	}

	err = s.sessions.CleanupExpired(ctx, now, cleanupBatchSize)
	if err != nil {
		return auth.Principal{}, operationError("CleanupExpired", err)
	}

	return result, nil
}

func loginState(user auth.User, active *auth.TOTP, policy auth.Policy) auth.SessionState {
	state := auth.SessionStateAuthenticated
	switch {
	case user.State == auth.UserStatePending:
		state = auth.SessionStateActivationRequired
	case active != nil:
		state = auth.SessionStateTOTPRequired
	case policy == auth.PolicyRequired:
		state = auth.SessionStateTOTPSetupRequired
	default:
	}

	return state
}

func loginAllowed(user auth.User, now time.Time) bool {
	if !user.Role.IsValid() {
		return false
	}
	if user.State == auth.UserStatePending {
		return user.TemporaryExpiresAt.Valid && now.Before(user.TemporaryExpiresAt.Val)
	}

	return user.State == auth.UserStateActive
}

// activeFactor is the user's active TOTP factor, or nil when none is enrolled.
func (s *Service) activeFactor(ctx context.Context, userID auth.UserID) (*auth.TOTP, error) {
	active, found, err := s.totp.GetActiveTOTP(ctx, userID)
	if err != nil {
		return nil, operationError("GetActiveTOTP", err)
	}

	if !found {
		active = nil
	}

	return active, nil
}
