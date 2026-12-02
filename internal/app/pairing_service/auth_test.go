package pairing_service_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	service "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func TestAuthenticatedPairingFailsClosed(t *testing.T) {
	t.Parallel()
	baseline := &service.Service{}
	_, err := baseline.BeginAuthenticated(t.Context(), auth.Principal{}, "token")
	require.ErrorIs(t, err, errorz.BackendFailure)
	_, err = baseline.ConfirmAuthenticated(t.Context(), auth.Principal{})
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.ErrorIs(t, baseline.CancelAuthenticated(t.Context(), auth.Principal{}), errorz.BackendFailure)
}

func businessPrincipal(
	t *testing.T,
	handle *postgres.Database,
	manager *postgres.Manager,
	login string,
) (*auth_service.Service, auth.Principal) {
	t.Helper()
	repo := postgres.NewAuthRepo(handle)
	now := time.Unix(1_700_000_000, 0).UTC()
	uid := ids.UserIDFromUUID(uuid.New())
	sid := ids.SessionIDFromUUID(uuid.New())
	role := auth.RoleOwner
	if login == "Second" {
		role = auth.RoleOperator
	}
	user := auth.User{
		ID:                 uid,
		Login:              login,
		Role:               role,
		State:              auth.UserActive,
		PasswordPHC:        "fixture",
		CredentialsVersion: 1,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	session := auth.Session{
		ID:                 sid,
		UserID:             uid,
		TokenVerifier:      [32]byte{},
		State:              auth.SessionAuthenticated,
		CredentialsVersion: 1,
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Hour),
		IdleExpiresAt:      now.Add(time.Hour),
	}
	// Token hashes are unique, though these tests use verified principals directly.
	tokenID := sid.UUID()
	copy(session.TokenVerifier[:], tokenID[:])
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		existing, lookupErr := repo.GetUserByLogin(ctx, "fixture-owner")
		if lookupErr != nil {
			return lookupErr
		}
		var insertUserErr error
		if role == auth.RoleOwner && existing != nil {
			user.ID = existing.ID
			session.UserID = user.ID
			insertUserErr = repo.UpdateUser(ctx, user)
		} else {
			insertUserErr = repo.InsertUser(ctx, user)
		}
		if insertUserErr != nil {
			return insertUserErr
		}

		settings, err := repo.LockSettings(ctx, true)
		if err != nil {
			return err
		}
		settings.Policy = auth.PolicyOptional
		updateSettingsErr := repo.UpdateSettings(ctx, settings)
		if updateSettingsErr != nil {
			return updateSettingsErr
		}

		return repo.InsertSession(ctx, session)
	}))
	principal, err := auth.NewPrincipal(session, user)
	require.NoError(t, err)

	return auth_service.New(
		repo,
		manager,
		nil,
		nil,
		nil,
		ids.SignerID{},
		func() time.Time { return now },
		auth_service.Config{},
	), principal
}

func resetBusinessUser(
	ctx context.Context,
	handle *postgres.Database,
	manager *postgres.Manager,
	principal auth.Principal,
) error {
	repo := postgres.NewAuthRepo(handle)

	return manager.Do(ctx, func(ctx context.Context) error {
		_, lockSettingsErr := repo.LockSettings(ctx, false)
		if lockSettingsErr != nil {
			return lockSettingsErr
		}
		users, err := repo.LockUsers(ctx, []auth.UserID{principal.UserID()})
		if err != nil {
			return err
		}
		user := users[0]
		user.CredentialsVersion++
		updateUserErr := repo.UpdateUser(ctx, user)
		if updateUserErr != nil {
			return updateUserErr
		}

		return repo.DeleteUserSessions(ctx, user.ID)
	})
}

func TestAuthenticatedPairingAuditAndRevocation(t *testing.T) {
	t.Parallel()
	for _, failAudit := range []bool{false, true} {
		t.Run(strconv.FormatBool(failAudit), func(t *testing.T) {
			t.Parallel()
			live := newLiveFixture(t)
			manager := postgres.NewManager(live.handle)
			authorizer, principal := businessPrincipal(t, live.handle, manager, "Owner")
			secured, err := live.service.withAuthorizer(authorizer)
			require.NoError(t, err)
			_, err = secured.BeginAuthenticated(t.Context(), principal, live.token)
			require.NoError(t, err)
			if failAudit {
				live.identity.signAuditErr = errors.New("audit signing failed")
			}
			_, err = secured.ConfirmAuthenticated(t.Context(), principal)
			if failAudit {
				require.Error(t, err)
				require.Zero(t, live.count(t, "SELECT count(*) FROM hub_pairing"))
				require.Zero(t, live.count(t, "SELECT count(*) FROM audit_events"))
			} else {
				require.NoError(t, err)
				var kind, login string
				var user uuid.UUID
				require.NoError(
					t,
					live.database.Owner.QueryRow(t.Context(), `SELECT actor_kind,actor_user_id,actor_login_snapshot FROM audit_events`).
						Scan(&kind, &user, &login),
				)
				require.Equal(t, "human", kind)
				require.Equal(t, principal.UserID().UUID(), user)
				require.Equal(t, "Owner", login)
			}
			require.NoError(t, resetBusinessUser(t.Context(), live.handle, manager, principal))
			require.ErrorIs(t, secured.CancelAuthenticated(t.Context(), principal), auth.ErrUnauthorized)
			_, err = secured.BeginAuthenticated(t.Context(), principal, live.token)
			require.ErrorIs(t, err, auth.ErrUnauthorized)
			_, err = secured.ConfirmAuthenticated(t.Context(), principal)
			require.ErrorIs(t, err, auth.ErrUnauthorized)
		})
	}
}
