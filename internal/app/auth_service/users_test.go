package auth_service_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/view"
)

// Missing revocation, UUID replacement or response redaction breaks this lifecycle.
func TestUserLifecycle(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserActive, auth.PolicyOptional)
	p := fixture.principal(t, fixture.login(t).Token)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationPassword, Password: []byte("temporary")}
	first, err := fixture.service.CreateUser(
		t.Context(),
		p,
		auth_service.CreateUserDTO{Login: "Alice", Confirmation: confirmation},
	)
	require.NoError(t, err)
	id := ids.UserIDFromUUID(first.User.UserID)
	require.Equal(t, "pending", first.User.Status)
	require.Equal(t, "Alice", first.User.Login)
	require.NotEmpty(t, first.TemporaryPassword)
	require.NotNil(t, first.User.ActivationExpiresAt)
	_, err = fixture.service.CreateUser(
		t.Context(),
		p,
		auth_service.CreateUserDTO{Login: "ALICE", Confirmation: confirmation},
	)
	require.ErrorIs(t, err, auth.ErrLoginConflict)
	login, err := fixture.service.CreateSession(
		t.Context(),
		auth_service.CreateSessionDTO{Login: "alice", Password: []byte(first.TemporaryPassword)},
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
	d, err := fixture.repo.GetDraft(t.Context(), limited.SessionID(), ids.GenerationIDFromUUID(draft.SetupID))
	require.NoError(t, err)
	require.Nil(t, d)
	third, err := fixture.service.ResetUser(t.Context(), p, id, confirmation)
	require.NoError(t, err)
	require.NotEqual(t, second.TemporaryPassword, third.TemporaryPassword)
	require.NoError(t, fixture.service.DeleteUser(t.Context(), p, id, confirmation))
	_, err = fixture.service.ResetUser(t.Context(), p, id, confirmation)
	require.ErrorIs(t, err, auth.ErrStateConflict)
	deleted, err := fixture.service.GetUser(t.Context(), p, id)
	require.NoError(t, err)
	require.Equal(t, "deleted", deleted.Status)
	require.Nil(t, deleted.ActivationExpiresAt)
	replacement, err := fixture.service.CreateUser(
		t.Context(),
		p,
		auth_service.CreateUserDTO{Login: "Alice", Confirmation: confirmation},
	)
	require.NoError(t, err)
	require.NotEqual(t, first.User.UserID, replacement.User.UserID)
	list, err := fixture.service.ListUsers(t.Context(), p, auth_service.ListUsersDTO{})
	require.NoError(t, err)
	require.Len(t, list.Items, 3)
	require.EqualValues(t, 3, list.Pager.Total)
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
			state, policy := auth.UserActive, auth.PolicyOptional
			if mode == "activation" {
				state = auth.UserPending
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
			absent, err := ids.NewUserID()
			require.NoError(t, err)
			confirmation := auth.Confirmation{Kind: auth.ConfirmationPassword, Password: []byte("temporary")}
			_, err = fixture.service.ListUsers(t.Context(), p, auth_service.ListUsersDTO{})
			require.ErrorIs(t, err, auth.ErrForbidden)
			_, err = fixture.service.GetUser(t.Context(), p, absent)
			require.ErrorIs(t, err, auth.ErrForbidden)
			_, err = fixture.service.GetSettings(t.Context(), p)
			require.ErrorIs(t, err, auth.ErrForbidden)
			_, err = fixture.service.CreateUser(
				t.Context(),
				p,
				auth_service.CreateUserDTO{Login: "operator", Confirmation: confirmation},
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
			fixture := setup(t, auth.UserActive, auth.PolicyOptional)
			var p auth.Principal
			var confirmation, wrong auth.Confirmation
			if factor {
				var draft view.AuthTOTPSetup
				p, draft, _ = ownerFactor(t, fixture)
				confirmation = auth.Confirmation{Kind: auth.ConfirmationTOTP, Code: setupCode(t, draft, fixture.now)}
				wrong = auth.Confirmation{Kind: auth.ConfirmationPassword, Password: []byte("temporary")}
			} else {
				p = fixture.principal(t, fixture.login(t).Token)
				confirmation = auth.Confirmation{Kind: auth.ConfirmationPassword, Password: []byte("temporary")}
				wrong = auth.Confirmation{Kind: auth.ConfirmationTOTP, Code: "123456"}
			}
			_, err := fixture.service.CreateUser(
				t.Context(),
				p,
				auth_service.CreateUserDTO{Login: "Alice", Confirmation: wrong},
			)
			require.ErrorIs(t, err, auth.ErrUnauthorized)
			issued, err := fixture.service.CreateUser(
				t.Context(),
				p,
				auth_service.CreateUserDTO{Login: "Alice", Confirmation: confirmation},
			)
			require.NoError(t, err)
			id := ids.UserIDFromUUID(issued.User.UserID)
			_, err = fixture.service.ResetUser(t.Context(), p, id, wrong)
			require.ErrorIs(t, err, auth.ErrUnauthorized)
			require.ErrorIs(t, fixture.service.DeleteUser(t.Context(), p, id, wrong), auth.ErrUnauthorized)
			absent, err := ids.NewUserID()
			require.NoError(t, err)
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
	fixture := setup(t, auth.UserActive, auth.PolicyOptional)
	owner := fixture.principal(t, fixture.login(t).Token)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationPassword, Password: []byte("temporary")}
	issued, err := fixture.service.CreateUser(
		t.Context(),
		owner,
		auth_service.CreateUserDTO{Login: "Alice", Confirmation: confirmation},
	)
	require.NoError(t, err)
	login, err := fixture.service.CreateSession(
		t.Context(),
		auth_service.CreateSessionDTO{Login: "Alice", Password: []byte(issued.TemporaryPassword)},
	)
	require.NoError(t, err)
	limited := fixture.principal(t, login.Token)
	draft, err := fixture.service.CreateTOTPSetup(t.Context(), limited)
	require.NoError(t, err)
	activated, err := fixture.service.Activate(
		t.Context(),
		limited,
		auth_service.ActivateDTO{
			Password: []byte("permanent operator password"),
			TOTP:     proof(draft, setupCode(t, draft, fixture.now)),
		},
	)
	require.NoError(t, err)
	id := ids.UserIDFromUUID(issued.User.UserID)
	before, err := fixture.service.GetUser(t.Context(), owner, id)
	require.NoError(t, err)
	require.True(t, before.TOTPEnabled)
	require.Nil(t, before.ActivationExpiresAt)
	reset, err := fixture.service.ResetUser(t.Context(), owner, id, confirmation)
	require.NoError(t, err)
	require.False(t, reset.User.TOTPEnabled)
	factor, err := fixture.repo.GetActiveTOTP(t.Context(), id)
	require.NoError(t, err)
	require.Nil(t, factor)
	_, err = fixture.service.Authenticate(t.Context(), activated.Token, false)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, err = fixture.service.CreateSession(
		t.Context(),
		auth_service.CreateSessionDTO{Login: "Alice", Password: []byte("permanent operator password")},
	)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	after, err := fixture.service.GetUser(t.Context(), owner, id)
	require.NoError(t, err)
	require.False(t, after.TOTPEnabled)
}
