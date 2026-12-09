package authservice_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/view"
)

// Missing revocation, UUID replacement or response redaction breaks this lifecycle.
func TestUserLifecycle(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	p := fixture.principal(t, fixture.login(t).Token)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
	first, err := fixture.service.CreateUser(
		t.Context(),
		p,
		authservice.CreateUserDTO{Login: "Alice", Confirmation: confirmation},
	)
	require.NoError(t, err)
	id := ids.UserID(first.User.UserID)
	require.Equal(t, "pending", first.User.Status)
	require.Equal(t, "Alice", first.User.Login)
	require.NotEmpty(t, first.TemporaryPassword)
	require.True(t, first.User.ActivationExpiresAt.Valid)
	_, err = fixture.service.CreateUser(
		t.Context(),
		p,
		authservice.CreateUserDTO{Login: "ALICE", Confirmation: confirmation},
	)
	require.ErrorIs(t, err, auth.ErrLoginConflict)
	login, err := fixture.service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "alice", Password: []byte(first.TemporaryPassword)},
	)
	require.NoError(t, err)
	limited := fixture.principal(t, login.Token)
	draft, err := fixture.service.CreateTOTPSetup(t.Context(), limited)
	require.NoError(t, err)
	second, err := fixture.service.ResetUser(t.Context(), p, id, confirmation)
	require.NoError(t, err)
	require.Equal(t, first.User.UserID, second.User.UserID)
	require.NotEqual(t, first.TemporaryPassword, second.TemporaryPassword)
	_, err = fixture.service.Authenticate(t.Context(), login.Token, false)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, found, err := fixture.repo.GetDraft(t.Context(), limited.SessionID(), ids.GenerationID(draft.SetupID))
	require.NoError(t, err)
	require.False(t, found)
	third, err := fixture.service.ResetUser(t.Context(), p, id, confirmation)
	require.NoError(t, err)
	require.NotEqual(t, second.TemporaryPassword, third.TemporaryPassword)
	require.NoError(t, fixture.service.DeleteUser(t.Context(), p, id, confirmation))
	_, err = fixture.service.ResetUser(t.Context(), p, id, confirmation)
	require.ErrorIs(t, err, auth.ErrStateConflict)
	require.ErrorIs(t, err, errorz.UserStateInvalid, "on another user a state conflict is the user's state")
	deleted, err := fixture.service.GetUser(t.Context(), p, id)
	require.NoError(t, err)
	require.Equal(t, "deleted", deleted.Status)
	require.False(t, deleted.ActivationExpiresAt.Valid)
	replacement, err := fixture.service.CreateUser(
		t.Context(),
		p,
		authservice.CreateUserDTO{Login: "Alice", Confirmation: confirmation},
	)
	require.NoError(t, err)
	require.NotEqual(t, first.User.UserID, replacement.User.UserID)
	list, err := fixture.service.ListUsers(t.Context(), p, authservice.ListUsersDTO{})
	require.NoError(t, err)
	require.Len(t, list.Items, 3)
	require.Equal(t, 3, list.Total)
	_, err = fixture.service.ResetUser(t.Context(), p, p.UserID(), confirmation)
	require.ErrorIs(t, err, auth.ErrOwnerProtected)
	require.ErrorIs(t, fixture.service.DeleteUser(t.Context(), p, p.UserID(), confirmation), auth.ErrOwnerProtected)
}

// Current role and flow, rather than cached principal metadata, guard every owner endpoint.
func TestUserOwnerAccess(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"operator", "activation", "setup", "totp"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			state, policy := auth.UserStateActive, auth.PolicyOptional
			if mode == "activation" {
				state = auth.UserStatePending
			}
			if mode == "setup" {
				policy = auth.PolicyRequired
			}
			fixture := setup(t, state, policy)
			var p auth.Principal
			if mode == "totp" {
				_, _, _ = ownerFactor(t, fixture)
				p = fixture.principal(t, fixture.login(t).Token)
			} else {
				p = fixture.principal(t, fixture.login(t).Token)
			}
			if mode == "operator" {
				require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
					fixture.user.Role = auth.RoleOperator

					return fixture.repo.UpdateUser(ctx, fixture.user)
				}))
			}
			absent := ids.NewUserID()
			confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
			_, err := fixture.service.ListUsers(t.Context(), p, authservice.ListUsersDTO{})
			require.ErrorIs(t, err, auth.ErrForbidden)
			_, err = fixture.service.GetUser(t.Context(), p, absent)
			require.ErrorIs(t, err, auth.ErrForbidden)
			_, err = fixture.service.GetSettings(t.Context(), p)
			require.ErrorIs(t, err, auth.ErrForbidden)
			_, err = fixture.service.CreateUser(
				t.Context(),
				p,
				authservice.CreateUserDTO{Login: "operator", Confirmation: confirmation},
			)
			require.ErrorIs(t, err, auth.ErrForbidden)
			_, err = fixture.service.ResetUser(t.Context(), p, absent, confirmation)
			require.ErrorIs(t, err, auth.ErrForbidden)
			require.ErrorIs(t, fixture.service.DeleteUser(t.Context(), p, absent, confirmation), auth.ErrForbidden)
			_, err = fixture.service.UpdatePolicy(t.Context(), p, policy, nil)
			require.ErrorIs(t, err, auth.ErrForbidden)
		})
	}
}

func TestUserConfirmationKindAndAbsent(t *testing.T) {
	t.Parallel()
	for _, factor := range []bool{false, true} {
		t.Run(strconv.FormatBool(factor), func(t *testing.T) {
			t.Parallel()
			fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
			var p auth.Principal
			var confirmation, wrong auth.Confirmation
			if factor {
				var draft view.AuthTOTPSetupView
				p, draft, _ = ownerFactor(t, fixture)
				confirmation = auth.Confirmation{
					Kind: auth.ConfirmationKindTOTP,
					Code: setupCode(t, draft, fixture.now),
				}
				wrong = auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
			} else {
				p = fixture.principal(t, fixture.login(t).Token)
				confirmation = auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
				wrong = auth.Confirmation{Kind: auth.ConfirmationKindTOTP, Code: "123456"}
			}
			_, err := fixture.service.CreateUser(
				t.Context(),
				p,
				authservice.CreateUserDTO{Login: "Alice", Confirmation: wrong},
			)
			require.ErrorIs(t, err, auth.ErrUnauthorized)
			issued, err := fixture.service.CreateUser(
				t.Context(),
				p,
				authservice.CreateUserDTO{Login: "Alice", Confirmation: confirmation},
			)
			require.NoError(t, err)
			id := ids.UserID(issued.User.UserID)
			_, err = fixture.service.ResetUser(t.Context(), p, id, wrong)
			require.ErrorIs(t, err, auth.ErrUnauthorized)
			require.ErrorIs(t, fixture.service.DeleteUser(t.Context(), p, id, wrong), auth.ErrUnauthorized)
			absent := ids.NewUserID()
			_, err = fixture.service.GetUser(t.Context(), p, absent)
			require.ErrorIs(t, err, auth.ErrNotFound)
			_, err = fixture.service.ResetUser(t.Context(), p, absent, confirmation)
			require.ErrorIs(t, err, auth.ErrNotFound)
			require.ErrorIs(t, fixture.service.DeleteUser(t.Context(), p, absent, confirmation), auth.ErrNotFound)
		})
	}
}

func TestUserResetRemovesActiveFactor(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	owner := fixture.principal(t, fixture.login(t).Token)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
	issued, err := fixture.service.CreateUser(
		t.Context(),
		owner,
		authservice.CreateUserDTO{Login: "Alice", Confirmation: confirmation},
	)
	require.NoError(t, err)
	login, err := fixture.service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "Alice", Password: []byte(issued.TemporaryPassword)},
	)
	require.NoError(t, err)
	limited := fixture.principal(t, login.Token)
	draft, err := fixture.service.CreateTOTPSetup(t.Context(), limited)
	require.NoError(t, err)
	activated, err := fixture.service.Activate(
		t.Context(),
		limited,
		authservice.ActivateDTO{
			Password: []byte("permanent operator password"),
			TOTP:     proof(draft, setupCode(t, draft, fixture.now)),
		},
	)
	require.NoError(t, err)
	id := ids.UserID(issued.User.UserID)
	before, err := fixture.service.GetUser(t.Context(), owner, id)
	require.NoError(t, err)
	require.True(t, before.TOTPEnabled)
	require.False(t, before.ActivationExpiresAt.Valid)
	reset, err := fixture.service.ResetUser(t.Context(), owner, id, confirmation)
	require.NoError(t, err)
	require.False(t, reset.User.TOTPEnabled)
	_, found, err := fixture.repo.GetActiveTOTP(t.Context(), id)
	require.NoError(t, err)
	require.False(t, found)
	_, err = fixture.service.Authenticate(t.Context(), activated.Token, false)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, err = fixture.service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "Alice", Password: []byte("permanent operator password")},
	)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	after, err := fixture.service.GetUser(t.Context(), owner, id)
	require.NoError(t, err)
	require.False(t, after.TOTPEnabled)
}
