package auth

import (
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/transition"
	"github.com/gokern/werr/v2"
)

// maxPasswordPHCLength is the longest stored password hash the users table
// accepts.
const maxPasswordPHCLength = 512

// userTransitions is the user's table. A pending user activates by replacing
// the temporary password, an owner's reset sends an active or pending user
// back to pending with a fresh one, and deletion ends either. deleted has no
// way out.
var userTransitions = transition.New(map[UserState][]UserState{
	UserStatePending: {UserStateActive, UserStateDeleted, UserStatePending},
	UserStateActive:  {UserStateDeleted, UserStatePending},
	UserStateDeleted: nil,
})

// UserParams is what a new user is created from: who they are and the
// temporary password they are first given.
type UserParams struct {
	ID                 UserID
	Login              string
	Role               Role
	PasswordPHC        string
	TemporaryExpiresAt time.Time
}

// NewUser creates a user in pending, holding a temporary password that expires
// after now, at credentials version one. The rules are the ones the users table
// holds: a login of ASCII letters, digits and the three separators, a known
// role, a stored hash that fits the column, and an expiry in the future.
func NewUser(params UserParams, now time.Time) (User, error) {
	_, err := NormalizeLogin(params.Login)
	if err != nil {
		return User{}, err
	}

	switch {
	case !params.Role.IsValid():
		return User{}, werr.Wrapf(ErrInvalidInput, "role %q is not a role", params.Role)
	case params.ID.IsZero():
		return User{}, werr.Wrapf(ErrInvalidInput, "the user has no identifier")
	case params.PasswordPHC == "" || len(params.PasswordPHC) > maxPasswordPHCLength:
		return User{}, werr.Wrapf(ErrInvalidInput, "the temporary password hash is empty or too long")
	case !params.TemporaryExpiresAt.After(now):
		return User{}, werr.Wrapf(ErrInvalidInput, "the temporary password has already expired")
	}

	return User{
		HasTOTP:            false,
		ID:                 params.ID,
		Login:              params.Login,
		Role:               params.Role,
		State:              UserStatePending,
		PasswordPHC:        params.PasswordPHC,
		TemporaryExpiresAt: null.From(params.TemporaryExpiresAt),
		CredentialsVersion: 1,
		CreatedAt:          now,
		UpdatedAt:          now,
	}, nil
}

// allow asks the table whether the move is declared. A refusal is the user
// state conflict the operator surface already answers, and keeps both states.
func (u *User) allow(to UserState) error {
	err := userTransitions.Check(u.State, to)
	if err != nil {
		return werr.Wrap(errors.Join(ErrStateConflict, err))
	}

	return nil
}

// Activate replaces the temporary password with the one the user chose and
// makes them active. Every session issued under the old credentials stops
// matching, because the credentials version moves. A login is renamed only when
// one is given.
func (u *User) Activate(passwordPHC string, login null.Null[string], now time.Time) error {
	err := u.allow(UserStateActive)
	if err != nil {
		return err
	}

	u.State = UserStateActive
	u.PasswordPHC = passwordPHC
	u.TemporaryExpiresAt = null.Null[time.Time]{}
	u.CredentialsVersion++
	u.UpdatedAt = now

	if login.Valid {
		u.Login = login.Val
	}

	return nil
}

// ChangePassword replaces the password hash of a user who keeps their state.
// The credentials version moves, so every session issued before stops matching.
func (u *User) ChangePassword(passwordPHC string, now time.Time) {
	u.PasswordPHC = passwordPHC
	u.CredentialsVersion++
	u.UpdatedAt = now
}

// Delete ends the user: no password, no temporary expiry, and a credentials
// version that no session issued before matches.
func (u *User) Delete(now time.Time) error {
	err := u.allow(UserStateDeleted)
	if err != nil {
		return err
	}

	u.State = UserStateDeleted
	u.PasswordPHC = ""
	u.TemporaryExpiresAt = null.Null[time.Time]{}
	u.CredentialsVersion++
	u.UpdatedAt = now

	return nil
}

// ResetCredentials sends the user back to pending under a fresh temporary
// password that expires at expiresAt. The second factor goes with the old
// credentials, and the credentials version moves.
func (u *User) ResetCredentials(passwordPHC string, expiresAt, now time.Time) error {
	err := u.allow(UserStatePending)
	if err != nil {
		return err
	}

	u.HasTOTP = false
	u.State = UserStatePending
	u.PasswordPHC = passwordPHC
	u.TemporaryExpiresAt = null.From(expiresAt)
	u.CredentialsVersion++
	u.UpdatedAt = now

	return nil
}

// SessionParams is what a session is issued from: whose it is, the digest of
// the token the client holds, how far it got, and when it ends.
type SessionParams struct {
	ID                 SessionID
	UserID             UserID
	TokenVerifier      [32]byte
	State              SessionState
	CredentialsVersion int64
	ExpiresAt          time.Time
	IdleExpiresAt      time.Time
}

// NewSession issues a session at now. The rules are the ones the sessions table
// holds: a known state, a positive credentials version, an absolute expiry
// after now, and an idle expiry after now that never outlasts the absolute one.
func NewSession(params SessionParams, now time.Time) (Session, error) {
	switch {
	case !params.State.IsValid():
		return Session{}, werr.Wrapf(ErrInvalidInput, "session state %q is not a state", params.State)
	case params.CredentialsVersion <= 0:
		return Session{}, werr.Wrapf(
			ErrInvalidInput,
			"credentials version %d is not positive",
			params.CredentialsVersion,
		)
	case !params.ExpiresAt.After(now):
		return Session{}, werr.Wrapf(ErrInvalidInput, "the session would already have ended")
	case !params.IdleExpiresAt.After(now) || params.IdleExpiresAt.After(params.ExpiresAt):
		return Session{}, werr.Wrapf(ErrInvalidInput, "the idle expiry is not within the session's lifetime")
	}

	return Session{
		ID:                 params.ID,
		UserID:             params.UserID,
		TokenVerifier:      params.TokenVerifier,
		State:              params.State,
		CredentialsVersion: params.CredentialsVersion,
		CreatedAt:          now,
		ExpiresAt:          params.ExpiresAt,
		IdleExpiresAt:      params.IdleExpiresAt,
	}, nil
}

// AcceptStep records the time step a code was accepted for, so the same code
// is never accepted twice.
func (t *TOTP) AcceptStep(step int64) {
	t.LastAcceptedStep = null.From(step)
}

// Activate turns a session-bound draft into the user's active generation: it
// is no longer bound to a session and no longer expires.
func (t *TOTP) Activate() {
	t.SessionID = SessionID{}
	t.ExpiresAt = null.Null[time.Time]{}
}

// ApplyPolicy sets the second-factor policy and moves its version, which is
// how a session issued under the old one is recognised as stale.
func (s *Settings) ApplyPolicy(policy Policy) {
	s.Policy = policy
	s.PolicyVersion++
}

// MarkProvisioned records that the initial owner exists.
func (s *Settings) MarkProvisioned(ownerID UserID, now time.Time) {
	s.InitializationState = InitializationStateProvisioned
	s.InitialOwnerID = ownerID
	s.ProvisionedAt = null.From(now)
}
