package vault_service_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	service "github.com/vilna-io/vks-signer/internal/app/vault_service"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

func TestAuthenticatedDecisionFailsClosedWithoutAuthorizer(t *testing.T) {
	t.Parallel()
	s := &service.Service{}
	_, err := s.DecideAuthenticated(t.Context(), auth.Principal{}, service.DecideDTO{})
	require.ErrorIs(t, err, errorz.BackendFailure)
}

// Real persistence and the production authorizer share the business transaction.
func businessPrincipal(
	t *testing.T,
	handle *postgres.Database,
	manager *postgres.Manager,
	login string,
) (*auth_service.Service, auth.Principal) {
	t.Helper()
	repo := postgres.NewAuthRepo(handle)
	now := testNow()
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

	return auth_service.New(repo, manager, nil, nil, nil, ids.SignerID{}, testNow, auth_service.Config{}), principal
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

type signingBarrier struct {
	*liveIdentity

	entered chan struct{}
	release chan struct{}
}

func (b signingBarrier) SignVaultDecisionCanonical(
	ctx context.Context,
	canonical domainsigner.VaultDecisionCanonical,
) ([]byte, error) {
	close(b.entered)
	<-b.release

	return b.liveIdentity.SignVaultDecisionCanonical(ctx, canonical)
}

func TestDecisionRevalidationAndOriginalActor(t *testing.T) {
	t.Parallel()
	t.Run("revoked replay and renamed owner session preserve original actor", func(t *testing.T) {
		t.Parallel()
		live := newLiveVaults(t, nil, testNow)
		row := live.seedInvited(t)
		authorizer, first := businessPrincipal(t, live.handle, live.manager, "First")
		_, operator := businessPrincipal(t, live.handle, live.manager, "Second")
		second := first
		secured, err := live.service.withAuthorizer(authorizer)
		require.NoError(t, err)
		request := service.DecideDTO{VaultID: row.VaultID.UUID(), Decision: string(vault.DecisionAccepted)}
		_, forbidden := secured.DecideAuthenticated(t.Context(), operator, request)
		require.ErrorIs(t, forbidden, auth.ErrForbidden)
		original, err := secured.DecideAuthenticated(t.Context(), first, request)
		require.NoError(t, err)
		before := live.read(t, row.VaultID).Acceptance.ArtifactBytes
		repo := postgres.NewAuthRepo(live.handle)
		require.NoError(t, live.manager.Do(t.Context(), func(ctx context.Context) error {
			_, lockSettingsErr := repo.LockSettings(ctx, false)
			if lockSettingsErr != nil {
				return lockSettingsErr
			}
			users, err := repo.LockUsers(ctx, []auth.UserID{first.UserID()})
			if err != nil {
				return err
			}
			owner := users[0]
			owner.Login = "Renamed"
			updateUserErr := repo.UpdateUser(ctx, owner)
			if updateUserErr != nil {
				return updateUserErr
			}
			sessionID := ids.SessionIDFromUUID(uuid.New())
			session := auth.Session{
				ID:                 sessionID,
				UserID:             owner.ID,
				TokenVerifier:      [32]byte{1},
				State:              auth.SessionAuthenticated,
				CredentialsVersion: owner.CredentialsVersion,
				CreatedAt:          testNow(),
				ExpiresAt:          testNow().Add(time.Hour),
				IdleExpiresAt:      testNow().Add(time.Hour),
			}
			insertSessionErr := repo.InsertSession(ctx, session)
			if insertSessionErr != nil {
				return insertSessionErr
			}
			second, err = auth.NewPrincipal(session, owner)

			return err
		}))
		replay, err := secured.DecideAuthenticated(t.Context(), second, request)
		require.NoError(t, err)
		require.Equal(t, original, replay)
		require.Equal(t, before, live.read(t, row.VaultID).Acceptance.ArtifactBytes)
		events := live.auditEvents(t)
		require.Len(t, events, 1)
		require.Equal(t, string(audit.ActorHuman), events[0].Actor.Kind)
		require.Equal(t, first.UserID().UUID(), *events[0].Actor.UserID)
		require.Equal(t, "First", *events[0].Actor.LoginSnapshot)
		require.NoError(t, resetBusinessUser(t.Context(), live.handle, live.manager, first))
		_, err = secured.DecideAuthenticated(t.Context(), first, request)
		require.ErrorIs(t, err, auth.ErrUnauthorized)
		require.Len(t, live.auditEvents(t), 1)
	})
	t.Run("reset wins while artifact signature is outside transaction", func(t *testing.T) {
		t.Parallel()
		live := newLiveVaults(t, nil, testNow)
		row := live.seedInvited(t)
		authorizer, principal := businessPrincipal(t, live.handle, live.manager, "Owner")
		barrier := signingBarrier{
			liveIdentity: live.identity,
			entered:      make(chan struct{}),
			release:      make(chan struct{}),
		}
		baseline := testNew(t,
			live.audit,
			service.NewDomainMapper(),
			barrier,
			live.manager,
			live.repo,
			service.NewRespMapper(),
			testNow,
		)
		secured, err := baseline.withAuthorizer(authorizer)
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() {
			_, err := secured.DecideAuthenticated(
				t.Context(),
				principal,
				service.DecideDTO{VaultID: row.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
			)
			done <- err
		}()
		<-barrier.entered
		require.NoError(t, resetBusinessUser(t.Context(), live.handle, live.manager, principal))
		close(barrier.release)
		require.ErrorIs(t, <-done, auth.ErrUnauthorized)
		require.Nil(t, live.read(t, row.VaultID).Acceptance)
		require.Empty(t, live.auditEvents(t))
	})
	t.Run("decision holds authorization locks before reset", func(t *testing.T) {
		t.Parallel()
		live := newLiveVaults(t, nil, testNow)
		row := live.seedInvited(t)
		authorizer, principal := businessPrincipal(t, live.handle, live.manager, "Owner")
		gate := &authorizationBarrier{inner: authorizer, entered: make(chan struct{}), release: make(chan struct{})}
		secured, err := live.service.withAuthorizer(gate)
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() {
			_, err := secured.DecideAuthenticated(
				t.Context(),
				principal,
				service.DecideDTO{VaultID: row.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
			)
			done <- err
		}()
		<-gate.entered
		resetDone := make(chan error, 1)
		resetStarted := make(chan struct{})
		go func() {
			close(resetStarted)
			resetDone <- resetBusinessUser(t.Context(), live.handle, live.manager, principal)
		}()
		<-resetStarted
		close(gate.release)
		require.NoError(t, <-done)
		require.NoError(t, <-resetDone)
		require.NotNil(t, live.read(t, row.VaultID).Acceptance)
		require.Len(t, live.auditEvents(t), 1)
	})
}

type authorizationBarrier struct {
	inner   *auth_service.Service
	calls   int
	entered chan struct{}
	release chan struct{}
}

func (b *authorizationBarrier) Authorize(
	ctx context.Context,
	p auth.Principal,
	action auth.Action,
	targets []auth.UserID,
) (auth.Actor, error) {
	actor, err := b.inner.Authorize(ctx, p, action, targets)
	b.calls++
	if err == nil && b.calls == 2 {
		close(b.entered)
		<-b.release
	}

	return actor, err
}

type failingHumanAuditor struct{ inner *auditservice.Service }

func (a failingHumanAuditor) Append(
	ctx context.Context,
	subject audit.Subject,
	event audit.EventType,
	hash string,
	now time.Time,
) (*audit.Event, error) {
	return a.inner.Append(ctx, subject, event, hash, now)
}

func (a failingHumanAuditor) AppendWithActor(
	ctx context.Context,
	subject audit.Subject,
	event audit.EventType,
	hash string,
	now time.Time,
	actor audit.Actor,
) (*audit.Event, error) {
	_, appendWithActorErr := a.inner.AppendWithActor(ctx, subject, event, hash, now, actor)
	if appendWithActorErr != nil {
		return nil, appendWithActorErr
	}

	return nil, fmt.Errorf("fail after real human audit insert: %w", errTestDouble)
}
func TestHumanAuditAtomicity(t *testing.T) {
	t.Parallel()
	live := newLiveVaults(t, nil, testNow)
	row := live.seedInvited(t)
	authorizer, principal := businessPrincipal(t, live.handle, live.manager, "Owner")
	baseline := testNew(t,
		failingHumanAuditor{inner: live.audit},
		service.NewDomainMapper(),
		live.identity,
		live.manager,
		live.repo,
		service.NewRespMapper(),
		testNow,
	)
	secured, err := baseline.withAuthorizer(authorizer)
	require.NoError(t, err)
	_, err = secured.DecideAuthenticated(
		t.Context(),
		principal,
		service.DecideDTO{VaultID: row.VaultID.UUID(), Decision: string(vault.DecisionAccepted)},
	)
	require.ErrorIs(t, err, errTestDouble)
	require.Nil(t, live.read(t, row.VaultID).Acceptance)
	require.Empty(t, live.auditEvents(t))
}

func TestAuthenticatedReadsRecheckRevokedSession(t *testing.T) {
	t.Parallel()
	live := newLiveVaults(t, nil, testNow)
	authorizer, principal := businessPrincipal(t, live.handle, live.manager, "Owner")
	secured, err := live.service.withAuthorizer(authorizer)
	require.NoError(t, err)
	require.NoError(t, resetBusinessUser(t.Context(), live.handle, live.manager, principal))
	_, err = secured.Find(t.Context(), principal, invitedVault(t).VaultID)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, err = secured.FindInvitation(t.Context(), principal, invitedVault(t).VaultID)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, err = secured.ListAndCount(t.Context(), principal, service.ListDTO{})
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, err = secured.ListInvitations(t.Context(), principal, service.ListDTO{})
	require.ErrorIs(t, err, auth.ErrUnauthorized)
}
