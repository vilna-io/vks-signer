package auth_test

import (
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/transition"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

func userParams(now time.Time) auth.UserParams {
	return auth.UserParams{
		ID:                 ids.NewUserID(),
		Login:              "Alice",
		Role:               auth.RoleOperator,
		PasswordPHC:        "phc:temporary",
		TemporaryExpiresAt: now.Add(24 * time.Hour),
	}
}

func userIn(t *testing.T, state auth.UserState) auth.User {
	t.Helper()

	now := time.Date(2026, time.October, 1, 9, 0, 0, 0, time.UTC)
	user, err := auth.NewUser(userParams(now), now)
	require.NoError(t, err)

	user.State = state

	return user
}

// A new user waits for their first password: pending, version one, a temporary
// expiry, the login as it was written.
func TestNewUserIsPendingUnderATemporaryPassword(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.October, 1, 9, 0, 0, 0, time.UTC)
	params := userParams(now)

	user, err := auth.NewUser(params, now)
	require.NoError(t, err)

	require.Equal(t, auth.UserStatePending, user.State)
	require.Equal(t, int64(1), user.CredentialsVersion)
	require.Equal(t, "Alice", user.Login)
	require.Equal(t, auth.RoleOperator, user.Role)
	require.Equal(t, params.PasswordPHC, user.PasswordPHC)
	require.Equal(t, null.From(params.TemporaryExpiresAt), user.TemporaryExpiresAt)
	require.False(t, user.HasTOTP)
	require.Equal(t, now, user.CreatedAt)
	require.Equal(t, now, user.UpdatedAt)
}

func TestNewUserRefusesWhatTheTableRefuses(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.October, 1, 9, 0, 0, 0, time.UTC)

	for name, change := range map[string]func(*auth.UserParams){
		"a login with a space":      func(p *auth.UserParams) { p.Login = "a b" },
		"an empty login":            func(p *auth.UserParams) { p.Login = "" },
		"an unknown role":           func(p *auth.UserParams) { p.Role = "root" },
		"no identifier":             func(p *auth.UserParams) { p.ID = auth.UserID{} },
		"no password hash":          func(p *auth.UserParams) { p.PasswordPHC = "" },
		"a hash past the column":    func(p *auth.UserParams) { p.PasswordPHC = strings.Repeat("x", 513) },
		"an expiry at creation":     func(p *auth.UserParams) { p.TemporaryExpiresAt = now },
		"an expiry before creation": func(p *auth.UserParams) { p.TemporaryExpiresAt = now.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			params := userParams(now)
			change(&params)

			_, err := auth.NewUser(params, now)

			require.ErrorIs(t, err, auth.ErrInvalidInput)
		})
	}

	boundary := userParams(now)
	boundary.PasswordPHC = strings.Repeat("x", 512)

	_, err := auth.NewUser(boundary, now)
	require.NoError(t, err)
}

// Activating replaces the temporary password and moves the credentials version
// so no session issued before matches; the login changes only when one is given.
func TestActivateReplacesTheTemporaryPassword(t *testing.T) {
	t.Parallel()

	later := time.Date(2026, time.October, 2, 9, 0, 0, 0, time.UTC)

	kept := userIn(t, auth.UserStatePending)
	require.NoError(t, kept.Activate("phc:chosen", null.Null[string]{}, later))

	require.Equal(t, auth.UserStateActive, kept.State)
	require.Equal(t, "phc:chosen", kept.PasswordPHC)
	require.False(t, kept.TemporaryExpiresAt.Valid)
	require.Equal(t, int64(2), kept.CredentialsVersion)
	require.Equal(t, later, kept.UpdatedAt)
	require.Equal(t, "Alice", kept.Login)

	renamed := userIn(t, auth.UserStatePending)
	require.NoError(t, renamed.Activate("phc:chosen", null.From("owner"), later))
	require.Equal(t, "owner", renamed.Login)
}

func TestChangePasswordKeepsTheStateAndMovesTheVersion(t *testing.T) {
	t.Parallel()

	later := time.Date(2026, time.October, 2, 9, 0, 0, 0, time.UTC)
	user := userIn(t, auth.UserStateActive)

	user.ChangePassword("phc:new", later)

	require.Equal(t, auth.UserStateActive, user.State)
	require.Equal(t, "phc:new", user.PasswordPHC)
	require.Equal(t, int64(2), user.CredentialsVersion)
	require.Equal(t, later, user.UpdatedAt)
}

func TestDeleteClearsTheCredentialsAndEndsTheUser(t *testing.T) {
	t.Parallel()

	later := time.Date(2026, time.October, 2, 9, 0, 0, 0, time.UTC)

	for _, from := range []auth.UserState{auth.UserStatePending, auth.UserStateActive} {
		user := userIn(t, from)

		require.NoError(t, user.Delete(later))

		require.Equal(t, auth.UserStateDeleted, user.State)
		require.Empty(t, user.PasswordPHC)
		require.False(t, user.TemporaryExpiresAt.Valid)
		require.Equal(t, int64(2), user.CredentialsVersion)
		require.Equal(t, later, user.UpdatedAt)
	}
}

func TestResetCredentialsSendsTheUserBackToPending(t *testing.T) {
	t.Parallel()

	later := time.Date(2026, time.October, 2, 9, 0, 0, 0, time.UTC)
	expiry := later.Add(time.Hour)

	for _, from := range []auth.UserState{auth.UserStatePending, auth.UserStateActive} {
		user := userIn(t, from)
		user.HasTOTP = true

		require.NoError(t, user.ResetCredentials("phc:fresh", expiry, later))

		require.Equal(t, auth.UserStatePending, user.State)
		require.False(t, user.HasTOTP)
		require.Equal(t, "phc:fresh", user.PasswordPHC)
		require.Equal(t, null.From(expiry), user.TemporaryExpiresAt)
		require.Equal(t, int64(2), user.CredentialsVersion)
		require.Equal(t, later, user.UpdatedAt)
	}
}

// A deleted user never comes back: every command refuses, names both states,
// and the refusal is the state conflict the operator surface already answers.
func TestADeletedUserAllowsNoCommand(t *testing.T) {
	t.Parallel()

	later := time.Date(2026, time.October, 2, 9, 0, 0, 0, time.UTC)

	for name, command := range map[string]func(*auth.User) error{
		"Activate": func(u *auth.User) error { return u.Activate("phc", null.Null[string]{}, later) },
		"Delete":   func(u *auth.User) error { return u.Delete(later) },
		"Reset":    func(u *auth.User) error { return u.ResetCredentials("phc", later, later) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			user := userIn(t, auth.UserStateDeleted)
			before := user

			err := command(&user)

			require.ErrorIs(t, err, auth.ErrStateConflict)
			require.ErrorIs(t, err, transition.ErrForbidden)
			require.Equal(t, before, user, "a refused command left the user as it was")
		})
	}

	// An active user cannot be activated again.
	active := userIn(t, auth.UserStateActive)
	require.ErrorIs(t, active.Activate("phc", null.Null[string]{}, later), auth.ErrStateConflict)
}

func sessionParams(now time.Time) auth.SessionParams {
	return auth.SessionParams{
		ID:                 ids.NewSessionID(),
		UserID:             ids.NewUserID(),
		TokenVerifier:      [32]byte{1},
		State:              auth.SessionStateAuthenticated,
		CredentialsVersion: 3,
		ExpiresAt:          now.Add(12 * time.Hour),
		IdleExpiresAt:      now.Add(30 * time.Minute),
	}
}

func TestNewSessionCarriesItsWindow(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.October, 1, 9, 0, 0, 0, time.UTC)
	params := sessionParams(now)

	session, err := auth.NewSession(params, now)
	require.NoError(t, err)

	require.Equal(t, params.ID, session.ID)
	require.Equal(t, params.UserID, session.UserID)
	require.Equal(t, params.TokenVerifier, session.TokenVerifier)
	require.Equal(t, auth.SessionStateAuthenticated, session.State)
	require.Equal(t, int64(3), session.CredentialsVersion)
	require.Equal(t, now, session.CreatedAt)
	require.Equal(t, params.ExpiresAt, session.ExpiresAt)
	require.Equal(t, params.IdleExpiresAt, session.IdleExpiresAt)

	// A limited session's idle window is its whole life.
	limited := params
	limited.IdleExpiresAt = limited.ExpiresAt

	_, err = auth.NewSession(limited, now)
	require.NoError(t, err)
}

func TestNewSessionRefusesWhatTheTableRefuses(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.October, 1, 9, 0, 0, 0, time.UTC)

	for name, change := range map[string]func(*auth.SessionParams){
		"an unknown state":             func(p *auth.SessionParams) { p.State = "root" },
		"a zero credentials version":   func(p *auth.SessionParams) { p.CredentialsVersion = 0 },
		"an absolute expiry at start":  func(p *auth.SessionParams) { p.ExpiresAt = now },
		"an idle expiry at start":      func(p *auth.SessionParams) { p.IdleExpiresAt = now },
		"an idle expiry past the end":  func(p *auth.SessionParams) { p.IdleExpiresAt = p.ExpiresAt.Add(time.Second) },
		"an idle expiry before start":  func(p *auth.SessionParams) { p.IdleExpiresAt = now.Add(-time.Second) },
		"an absolute expiry before it": func(p *auth.SessionParams) { p.ExpiresAt = now.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			params := sessionParams(now)
			change(&params)

			_, err := auth.NewSession(params, now)

			require.ErrorIs(t, err, auth.ErrInvalidInput)
		})
	}
}

func TestDraftActivationDetachesItFromTheSession(t *testing.T) {
	t.Parallel()

	draft := auth.TOTP{
		GenerationID: ids.NewGenerationID(),
		UserID:       ids.NewUserID(),
		SessionID:    ids.NewSessionID(),
		Ciphertext:   []byte{1},
		ExpiresAt:    null.From(time.Unix(1, 0)),
	}

	draft.AcceptStep(7)
	draft.Activate()

	require.True(t, draft.SessionID.IsZero(), "an active generation is bound to no session")
	require.False(t, draft.ExpiresAt.Valid)
	require.Equal(t, null.From(int64(7)), draft.LastAcceptedStep)
}

func TestSettingsCommandsMoveTheirVersions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.October, 1, 9, 0, 0, 0, time.UTC)
	owner := ids.NewUserID()
	settings := auth.Settings{
		InitializationState: auth.InitializationStateFreshPending,
		Policy:              auth.PolicyOptional,
		PolicyVersion:       4,
	}

	settings.ApplyPolicy(auth.PolicyRequired)
	require.Equal(t, auth.PolicyRequired, settings.Policy)
	require.Equal(t, int64(5), settings.PolicyVersion)

	settings.MarkProvisioned(owner, now)
	require.Equal(t, auth.InitializationStateProvisioned, settings.InitializationState)
	require.Equal(t, owner, settings.InitialOwnerID)
	require.Equal(t, null.From(now), settings.ProvisionedAt)
}
