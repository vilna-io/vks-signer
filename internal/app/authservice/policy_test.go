package authservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/view"
)

func ownerFactor(t *testing.T, fixture *fixture) (auth.Principal, view.AuthTOTPSetupView, string) {
	t.Helper()
	p := fixture.principal(t, fixture.login(t).Token)
	draft, err := fixture.service.CreateTOTPSetup(t.Context(), p)
	require.NoError(t, err)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		p,
		authservice.ConfirmSetupDTO{
			SetupProof:   *proof(draft, setupCode(t, draft, fixture.now)),
			Confirmation: &confirmation,
		},
	)
	require.NoError(t, err)
	fixture.now = fixture.now.Add(30 * time.Second)
	login := fixture.login(t)
	p = fixture.principal(t, login.Token)
	full, err := fixture.service.VerifyTOTP(t.Context(), p, setupCode(t, draft, fixture.now))
	require.NoError(t, err)
	fixture.now = fixture.now.Add(30 * time.Second)

	return fixture.principal(t, full.Token), draft, full.Token
}

// Every transition has distinct retention rules; policy revisions alone never revoke.
func TestPolicyTransitionMatrix(t *testing.T) {
	t.Parallel()
	for _, source := range []auth.Policy{auth.PolicyDisabled, auth.PolicyOptional, auth.PolicyRequired} {
		for _, target := range []auth.Policy{auth.PolicyDisabled, auth.PolicyOptional, auth.PolicyRequired} {
			t.Run(string(source)+"_"+string(target), func(t *testing.T) {
				t.Parallel()
				fixture := setup(t, auth.UserStateActive, source)
				var p auth.Principal
				var draft view.AuthTOTPSetupView
				var token string
				confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
				if source == auth.PolicyDisabled {
					v := fixture.login(t)
					p = fixture.principal(t, v.Token)
					token = v.Token
				} else {
					p, draft, token = ownerFactor(t, fixture)
					confirmation = auth.Confirmation{
						Kind: auth.ConfirmationKindTOTP,
						Code: setupCode(t, draft, fixture.now),
					}
				}
				before, err := fixture.repo.GetSettings(t.Context())
				require.NoError(t, err)
				activeBefore, _, err := fixture.repo.GetActiveTOTP(t.Context(), p.UserID())
				require.NoError(t, err)
				confirmationPtr := &confirmation
				if source == target {
					confirmationPtr = nil
				}
				result, err := fixture.service.UpdatePolicy(t.Context(), p, target, confirmationPtr)
				if source == auth.PolicyDisabled && target == auth.PolicyRequired {
					require.ErrorIs(t, err, auth.ErrPolicyInvalid)

					return
				}
				require.NoError(t, err)
				require.Equal(t, string(target), result.TOTPPolicy)
				after, err := fixture.repo.GetSettings(t.Context())
				require.NoError(t, err)
				if source == target {
					require.Equal(t, before, after)
				} else {
					require.Equal(t, before.PolicyVersion+1, after.PolicyVersion)
				}
				active, found, err := fixture.repo.GetActiveTOTP(t.Context(), p.UserID())
				require.NoError(t, err)
				if target == auth.PolicyDisabled || source == auth.PolicyDisabled {
					require.False(t, found)
				} else {
					require.True(t, found)
					if source == target {
						require.Equal(t, activeBefore, active)
					}
				}
				_, err = fixture.service.Authenticate(t.Context(), token, false)
				if source != target && (target == auth.PolicyDisabled || target == auth.PolicyRequired) {
					require.ErrorIs(t, err, auth.ErrUnauthorized)
				} else {
					require.NoError(t, err)
					current, currentErr := fixture.service.Current(t.Context(), p)
					require.NoError(t, currentErr)
					require.Equal(t, string(auth.SessionStateAuthenticated), current.Flow.State)
					require.Equal(t, string(target), current.Flow.Policy)
					require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
						_, err := fixture.service.Authorize(ctx, p, auth.ActionManageUsers, nil)

						return err
					}))
				}
			})
		}
	}
}

func TestPolicyNoOpPreservesDraftAndCredentials(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	p, _, token := ownerFactor(t, fixture)
	draft, err := fixture.service.CreateTOTPSetup(t.Context(), p)
	require.NoError(t, err)
	user, _, err := fixture.repo.GetUser(t.Context(), p.UserID())
	require.NoError(t, err)
	active, _, err := fixture.repo.GetActiveTOTP(t.Context(), p.UserID())
	require.NoError(t, err)
	wrong := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("wrong")}
	_, err = fixture.service.UpdatePolicy(t.Context(), p, auth.PolicyOptional, &wrong)
	require.NoError(t, err)
	after, _, err := fixture.repo.GetUser(t.Context(), p.UserID())
	require.NoError(t, err)
	require.Equal(t, user, after)
	factor, _, err := fixture.repo.GetActiveTOTP(t.Context(), p.UserID())
	require.NoError(t, err)
	require.Equal(t, active, factor)
	_, found, err := fixture.repo.GetDraft(t.Context(), p.SessionID(), ids.GenerationID(draft.SetupID))
	require.NoError(t, err)
	require.True(t, found)
	_, err = fixture.service.Authenticate(t.Context(), token, false)
	require.NoError(t, err)
	settings, err := fixture.service.GetSettings(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, "optional", settings.TOTPPolicy)
	get, err := fixture.service.GetUser(t.Context(), p, p.UserID())
	require.NoError(t, err)
	require.True(t, get.TOTPEnabled)
	list, err := fixture.service.ListUsers(t.Context(), p, authservice.ListUsersDTO{})
	require.NoError(t, err)
	require.True(t, list.Items[0].TOTPEnabled)
}

func TestPolicyRelaxationPreservesSetupRestriction(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyRequired)
	p, draft, _ := ownerFactor(t, fixture)
	uid := ids.NewUserID()
	user := auth.User{
		ID:                 uid,
		Login:              "Alice",
		Role:               auth.RoleOperator,
		State:              auth.UserStateActive,
		PasswordPHC:        "test:password",
		CredentialsVersion: 1,
		CreatedAt:          fixture.now,
		UpdatedAt:          fixture.now,
	}
	require.NoError(
		t,
		fixture.manager.Do(t.Context(), func(ctx context.Context) error { return fixture.repo.InsertUser(ctx, user) }),
	)
	login, err := fixture.service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "Alice", Password: []byte("password")},
	)
	require.NoError(t, err)
	limited := fixture.principal(t, login.Token)
	require.Equal(t, auth.SessionStateTOTPSetupRequired, limited.State())
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindTOTP, Code: setupCode(t, draft, fixture.now)}
	_, err = fixture.service.UpdatePolicy(t.Context(), p, auth.PolicyOptional, &confirmation)
	require.NoError(t, err)
	after := fixture.principal(t, login.Token)
	require.Equal(t, auth.SessionStateTOTPSetupRequired, after.State())
	require.ErrorIs(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		_, err := fixture.service.Authorize(ctx, after, auth.ActionReadWork, nil)

		return err
	}), auth.ErrForbidden)
	_, err = fixture.service.CreateTOTPSetup(t.Context(), after)
	require.NoError(t, err)
}

func TestPolicyRequiredNeedsOwnerFactor(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	login := fixture.login(t)
	p := fixture.principal(t, login.Token)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
	before, err := fixture.repo.GetSettings(t.Context())
	require.NoError(t, err)
	_, err = fixture.service.UpdatePolicy(t.Context(), p, auth.PolicyRequired, &confirmation)
	require.ErrorIs(t, err, auth.ErrPolicyInvalid)
	after, err := fixture.repo.GetSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, before, after)
	_, err = fixture.service.Authenticate(t.Context(), login.Token, false)
	require.NoError(t, err)
}
