package transactionservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/authservice"
	service "github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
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
) (*authservice.Service, auth.Principal) {
	t.Helper()
	repo := postgres.NewAuthRepo(handle)
	now := testNow()
	uid := ids.UserID(uuid.New())
	sid := ids.SessionID(uuid.New())
	role := auth.RoleOwner
	if login == "Second" {
		role = auth.RoleOperator
	}
	user := auth.User{
		ID:                 uid,
		Login:              login,
		Role:               role,
		State:              auth.UserStateActive,
		PasswordPHC:        "fixture",
		CredentialsVersion: 1,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	session := auth.Session{
		ID:                 sid,
		UserID:             uid,
		TokenVerifier:      [32]byte{},
		State:              auth.SessionStateAuthenticated,
		CredentialsVersion: 1,
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Hour),
		IdleExpiresAt:      now.Add(time.Hour),
	}
	// Token hashes are unique, though these tests use verified principals directly.
	tokenID := sid.UUID()
	copy(session.TokenVerifier[:], tokenID[:])
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		existing, found, lookupErr := repo.GetUserByLogin(ctx, "fixture-owner")
		if lookupErr != nil {
			return lookupErr
		}
		var insertUserErr error
		if role == auth.RoleOwner && found {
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

	return authtest.NewAuthorizer(repo, manager, testNow), principal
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

func (b signingBarrier) SignTransactionDecisionCanonical(
	ctx context.Context,
	canonical domainsigner.TransactionDecisionCanonical,
) ([]byte, error) {
	close(b.entered)
	<-b.release

	return b.liveIdentity.SignTransactionDecisionCanonical(ctx, canonical)
}

func TestDecisionRevalidationAndOriginalActor(t *testing.T) {
	t.Parallel()
	t.Run("revoked replay and second user preserve original actor", func(t *testing.T) {
		t.Parallel()
		live := newLiveTransactions(t, nil, testNow)
		row := live.seedPending(t)
		authorizer, first := businessPrincipal(t, live.handle, live.manager, "First")
		_, second := businessPrincipal(t, live.handle, live.manager, "Second")
		secured, err := live.service.withAuthorizer(authorizer)
		require.NoError(t, err)
		request := service.DecideDTO{
			TransactionID: row.IntentID.UUID(),
			Decision:      string(transactiondomain.DecisionApproved),
		}
		original, err := secured.DecideAuthenticated(t.Context(), first, request)
		require.NoError(t, err)
		before := live.read(t, row.IntentID).Decision.ArtifactBytes
		replay, err := secured.DecideAuthenticated(t.Context(), second, request)
		require.NoError(t, err)
		require.Equal(t, original, replay)
		require.Equal(t, before, live.read(t, row.IntentID).Decision.ArtifactBytes)
		events := live.auditEvents(t)
		require.Len(t, events, 1)
		require.Equal(t, string(audit.ActorKindHuman), events[0].Actor.Kind)
		require.Equal(t, first.UserID().UUID(), events[0].Actor.UserID.Val)
		require.Equal(t, "First", events[0].Actor.LoginSnapshot.Val)
		require.NoError(t, resetBusinessUser(t.Context(), live.handle, live.manager, first))
		_, err = secured.DecideAuthenticated(t.Context(), first, request)
		require.ErrorIs(t, err, auth.ErrUnauthorized)
		require.Len(t, live.auditEvents(t), 1)
	})
	t.Run("reset wins while artifact signature is outside transaction", func(t *testing.T) {
		t.Parallel()
		live := newLiveTransactions(t, nil, testNow)
		row := live.seedPending(t)
		authorizer, principal := businessPrincipal(t, live.handle, live.manager, "Owner")
		barrier := signingBarrier{
			liveIdentity: live.identity,
			entered:      make(chan struct{}),
			release:      make(chan struct{}),
		}
		baseline := testNew(t, testDeps{
			auditor:      live.audit,
			domainMapper: service.NewDomainMapper(),
			identity:     barrier,
			manager:      live.manager,
			repo:         live.repo,
			respMapper:   service.NewRespMapper(),
			now:          testNow,
		})
		secured, err := baseline.withAuthorizer(authorizer)
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() {
			_, err := secured.DecideAuthenticated(
				t.Context(),
				principal,
				service.DecideDTO{
					TransactionID: row.IntentID.UUID(),
					Decision:      string(transactiondomain.DecisionApproved),
				},
			)
			done <- err
		}()
		<-barrier.entered
		require.NoError(t, resetBusinessUser(t.Context(), live.handle, live.manager, principal))
		close(barrier.release)
		require.ErrorIs(t, <-done, auth.ErrUnauthorized)
		require.Nil(t, live.read(t, row.IntentID).Decision)
		require.Empty(t, live.auditEvents(t))
	})
	t.Run("decision holds authorization locks before reset", func(t *testing.T) {
		t.Parallel()
		live := newLiveTransactions(t, nil, testNow)
		row := live.seedPending(t)
		authorizer, principal := businessPrincipal(t, live.handle, live.manager, "Owner")
		gate := &authorizationBarrier{inner: authorizer, entered: make(chan struct{}), release: make(chan struct{})}
		secured, err := live.service.withAuthorizer(gate)
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() {
			_, err := secured.DecideAuthenticated(
				t.Context(),
				principal,
				service.DecideDTO{
					TransactionID: row.IntentID.UUID(),
					Decision:      string(transactiondomain.DecisionApproved),
				},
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
		require.NotNil(t, live.read(t, row.IntentID).Decision)
		require.Len(t, live.auditEvents(t), 1)
	})
}

type authorizationBarrier struct {
	inner   *authservice.Service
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

type failingHumanAuditor struct{ inner *auditservice.Chain }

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

	return nil, werr.Wrapf(errTestDouble, "fail after real human audit insert")
}
func TestHumanAuditAtomicity(t *testing.T) {
	t.Parallel()
	live := newLiveTransactions(t, nil, testNow)
	row := live.seedPending(t)
	authorizer, principal := businessPrincipal(t, live.handle, live.manager, "Owner")
	baseline := testNew(t, testDeps{
		auditor:      failingHumanAuditor{inner: live.audit},
		domainMapper: service.NewDomainMapper(),
		identity:     live.identity,
		manager:      live.manager,
		repo:         live.repo,
		respMapper:   service.NewRespMapper(),
		now:          testNow,
	})
	secured, err := baseline.withAuthorizer(authorizer)
	require.NoError(t, err)
	_, err = secured.DecideAuthenticated(
		t.Context(),
		principal,
		service.DecideDTO{TransactionID: row.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved)},
	)
	require.ErrorIs(t, err, errTestDouble)
	require.Nil(t, live.read(t, row.IntentID).Decision)
	require.Empty(t, live.auditEvents(t))
}

func TestAuthenticatedReadsRecheckRevokedSession(t *testing.T) {
	t.Parallel()
	live := newLiveTransactions(t, nil, testNow)
	authorizer, principal := businessPrincipal(t, live.handle, live.manager, "Owner")
	secured, err := live.service.withAuthorizer(authorizer)
	require.NoError(t, err)
	require.NoError(t, resetBusinessUser(t.Context(), live.handle, live.manager, principal))
	_, err = secured.Find(t.Context(), principal, pendingTransaction(t).IntentID)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, err = secured.ListAndCount(t.Context(), principal, service.ListDTO{})
	require.ErrorIs(t, err, auth.ErrUnauthorized)
}
