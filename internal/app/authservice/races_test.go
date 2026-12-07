package authservice_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/authcrypto"
)

func reset(t *testing.T, fixture *fixture) {
	t.Helper()
	require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		_, err := fixture.repo.LockSettings(ctx, false)
		if err != nil {
			return err
		}
		users, err := fixture.repo.LockUsers(ctx, []auth.UserID{fixture.user.ID})
		if err != nil {
			return err
		}
		user := users[0]
		user.CredentialsVersion++
		user.PasswordPHC = "test:reset"
		user.State = auth.UserStatePending
		expiry := fixture.now.Add(time.Hour)
		user.TemporaryExpiresAt = null.From(expiry)
		err = fixture.repo.UpdateUser(ctx, user)
		if err != nil {
			return err
		}
		err = fixture.repo.DeleteUserTOTP(ctx, user.ID)
		if err != nil {
			return err
		}

		return fixture.repo.DeleteUserSessions(ctx, user.ID)
	}))
}

// Verification is parked outside Do; reset commits before final credential locking.
func TestResetVersusLogin(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	fixture.hash.verified = make(chan struct{})
	fixture.hash.release = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := fixture.service.CreateSession(
			t.Context(),
			authservice.CreateSessionDTO{Login: "owner", Password: []byte("temporary")},
		)
		done <- err
	}()
	<-fixture.hash.verified
	reset(t, fixture)
	close(fixture.hash.release)
	require.ErrorIs(t, <-done, auth.ErrUnauthorized)
}

// A reset or expiry that wins after activation's KDF cannot leave permanent credentials.
func TestActivationResetAndExpiry(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"reset", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			fixture := setup(t, auth.UserStatePending, auth.PolicyOptional)
			v := fixture.login(t)
			p := fixture.principal(t, v.Token)
			fixture.hash.verified = make(chan struct{})
			fixture.hash.release = make(chan struct{})
			done := make(chan error, 1)
			go func() {
				_, err := fixture.service.Activate(
					t.Context(),
					p,
					authservice.ActivateDTO{Password: []byte("new permanent password")},
				)
				done <- err
			}()
			<-fixture.hash.verified
			if mode == "reset" {
				reset(t, fixture)
			} else {
				fixture.now = fixture.user.TemporaryExpiresAt.Val
			}
			close(fixture.hash.release)
			require.ErrorIs(t, <-done, auth.ErrUnauthorized)
			user, _, err := fixture.repo.GetUser(t.Context(), fixture.user.ID)
			require.NoError(t, err)
			require.Equal(t, auth.UserStatePending, user.State)
			require.NotEqual(t, "test:new permanent password", user.PasswordPHC)
		})
	}
}

type barrierManager struct {
	authservice.Manager

	entered chan struct{}
	release chan struct{}
}

func (m barrierManager) Do(ctx context.Context, fn func(context.Context) error) error {
	m.entered <- struct{}{}
	<-m.release

	return m.Manager.Do(ctx, fn)
}

// Both proofs reach transaction entry before either can lock the active generation.
func TestParallelTOTP(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	v := fixture.login(t)
	p := fixture.principal(t, v.Token)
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
	a := fixture.login(t)
	b := fixture.login(t)
	principalA := fixture.principal(t, a.Token)
	principalB := fixture.principal(t, b.Token)
	manager := barrierManager{Manager: fixture.manager, entered: make(chan struct{}, 2), release: make(chan struct{})}
	service := authservice.New(authservice.Params{
		Settings:  fixture.repo,
		Users:     fixture.repo,
		Sessions:  fixture.repo,
		TOTP:      fixture.repo,
		Manager:   manager,
		Hasher:    fixture.hash,
		Codes:     authcrypto.NewTOTPCodes(),
		Protector: protector{},
		SignerID:  fixture.signerID,
		Now:       func() time.Time { return fixture.now },
		Config: authservice.Config{
			TempPasswordTTL:   24 * time.Hour,
			SessionTTL:        12 * time.Hour,
			SessionIdleTTL:    30 * time.Minute,
			LimitedSessionTTL: 10 * time.Minute,
			TOTPDraftTTL:      5 * time.Minute,
		},
	})
	code := setupCode(t, draft, fixture.now)
	results := make(chan error, 2)
	for _, principal := range []auth.Principal{principalA, principalB} {
		go func() { _, err := service.VerifyTOTP(t.Context(), principal, code); results <- err }()
	}
	<-manager.entered
	<-manager.entered
	close(manager.release)
	var successes int
	for range 2 {
		err := <-results
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, auth.ErrUnauthorized)
		}
	}
	require.Equal(t, 1, successes)
}
func TestAuthorizeUsesCurrentRows(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	v := fixture.login(t)
	p := fixture.principal(t, v.Token)
	require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		users, err := fixture.repo.LockUsers(ctx, []auth.UserID{fixture.user.ID})
		if err != nil {
			return err
		}
		user := users[0]
		user.Role = auth.RoleOperator

		return fixture.repo.UpdateUser(ctx, user)
	}))
	require.ErrorIs(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		_, err := fixture.service.Authorize(ctx, p, auth.ActionManageNode, nil)

		return err
	}), auth.ErrForbidden)
	require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		actor, err := fixture.service.Authorize(ctx, p, auth.ActionReadWork, nil)
		require.Equal(t, fixture.user.ID, actor.UserID)

		return err
	}))
	reset(t, fixture)
	require.ErrorIs(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		_, err := fixture.service.Authorize(ctx, p, auth.ActionReadWork, nil)

		return err
	}), auth.ErrUnauthorized)
}

// scheduledManager parks a real transaction after its settings lock. The other
// operation reports transaction entry before the lock is released: no sleeps.
type scheduledManager struct {
	authservice.Manager

	repo            authservice.SettingsRepository
	nth, calls      int
	exclusive       bool
	locked, release chan struct{}
	entered         chan struct{}
}

func (m *scheduledManager) Do(ctx context.Context, fn func(context.Context) error) error {
	m.calls++
	if m.entered != nil {
		m.entered <- struct{}{}
	}
	if m.calls != m.nth {
		return m.Manager.Do(ctx, fn)
	}

	return m.Manager.Do(ctx, func(ctx context.Context) error {
		_, err := m.repo.LockSettings(ctx, m.exclusive)
		if err != nil {
			return err
		}
		close(m.locked)
		<-m.release

		return fn(ctx)
	})
}
func serviceWithManager(fixture *fixture, manager authservice.Manager) *authservice.Service {
	return authservice.New(authservice.Params{
		Settings:  fixture.repo,
		Users:     fixture.repo,
		Sessions:  fixture.repo,
		TOTP:      fixture.repo,
		Manager:   manager,
		Hasher:    fixture.hash,
		Codes:     authcrypto.NewTOTPCodes(),
		Protector: protector{},
		SignerID:  fixture.signerID,
		Now:       func() time.Time { return fixture.now },
		Config: authservice.Config{
			TempPasswordTTL:   24 * time.Hour,
			SessionTTL:        12 * time.Hour,
			SessionIdleTTL:    30 * time.Minute,
			LimitedSessionTTL: 10 * time.Minute,
			TOTPDraftTTL:      5 * time.Minute,
		},
	})
}

// Policy and setup/login/reset must resolve in the settings-lock order. A
// stale operation cannot publish credentials, sessions or factors after revoke.
func TestPolicyForcedSchedules(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"setup", "login", "reset"} {
		for _, policyFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s_policyFirst_%t", operation, policyFirst), func(t *testing.T) {
				t.Parallel()
				fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
				p, draft, token := ownerFactor(t, fixture)
				confirmation := auth.Confirmation{
					Kind: auth.ConfirmationKindTOTP,
					Code: setupCode(t, draft, fixture.now),
				}
				// Reset's target is distinct from the owner; login races the same target.
				uid := ids.NewUserID()
				target := auth.User{
					ID:                 uid,
					Login:              "Alice",
					Role:               auth.RoleOperator,
					State:              auth.UserStateActive,
					PasswordPHC:        "test:alice password",
					CredentialsVersion: 1,
					CreatedAt:          fixture.now,
					UpdatedAt:          fixture.now,
				}
				require.NoError(
					t,
					fixture.manager.Do(
						t.Context(),
						func(ctx context.Context) error { return fixture.repo.InsertUser(ctx, target) },
					),
				)
				nth := 1
				if operation == "reset" {
					nth = 2
				}
				first := &scheduledManager{
					Manager: fixture.manager,
					repo:    fixture.repo,
					nth:     nth,
					locked:  make(chan struct{}),
					release: make(chan struct{}),
				}
				second := &scheduledManager{
					Manager: fixture.manager,
					repo:    fixture.repo,
					entered: make(chan struct{}, 4),
				}
				var policyService, otherService *authservice.Service
				if policyFirst {
					first.nth = 2
					first.exclusive = true
					policyService = serviceWithManager(fixture, first)
					otherService = serviceWithManager(fixture, second)
				} else {
					policyService = serviceWithManager(fixture, second)
					otherService = serviceWithManager(fixture, first)
				}
				change := func() error {
					_, err := policyService.UpdatePolicy(t.Context(), p, auth.PolicyDisabled, &confirmation)

					return err
				}
				other := func() error {
					switch operation {
					case "setup":
						_, err := otherService.CreateTOTPSetup(t.Context(), p)

						return err
					case "login":
						_, err := otherService.CreateSession(
							t.Context(),
							authservice.CreateSessionDTO{Login: "Alice", Password: []byte("alice password")},
						)

						return err
					case "reset":
						_, err := otherService.ResetUser(t.Context(), p, uid, confirmation)

						return err
					default:
						panic("unexpected operation")
					}
				}
				firstFn, secondFn := other, change
				if policyFirst {
					firstFn, secondFn = change, other
				}
				doneFirst, doneSecond := make(chan error, 1), make(chan error, 1)
				go func() { doneFirst <- firstFn() }()
				<-first.locked
				go func() { doneSecond <- secondFn() }()
				<-second.entered
				close(first.release)
				require.NoError(t, <-doneFirst)
				secondErr := <-doneSecond
				if (policyFirst && operation != "login") || (!policyFirst && operation == "reset") {
					require.ErrorIs(t, secondErr, auth.ErrUnauthorized)
				} else {
					require.NoError(t, secondErr)
				}
				// Reset consumes the owner's same step first, so the losing policy fails and
				// preserves optional. Other successful policy writes revoke the old token.
				settings, err := fixture.repo.GetSettings(t.Context())
				require.NoError(t, err)
				if !policyFirst && operation == "reset" {
					require.Equal(t, auth.PolicyOptional, settings.Policy)
				} else {
					require.Equal(t, auth.PolicyDisabled, settings.Policy)
					_, err = fixture.service.Authenticate(t.Context(), token, false)
					require.ErrorIs(t, err, auth.ErrUnauthorized)
				}
			})
		}
	}
}

func TestParallelNormalizedUserCreates(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	p := fixture.principal(t, fixture.login(t).Token)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
	// Separate per-operation managers allow both snapshots through and park the
	// two final writes before competing for their shared owner's sorted user lock.
	managers := make([]*scheduledManager, 0, 2)
	for range 2 {
		managers = append(
			managers,
			&scheduledManager{
				Manager: fixture.manager,
				repo:    fixture.repo,
				nth:     2,
				locked:  make(chan struct{}),
				release: make(chan struct{}),
			},
		)
	}
	done := make(chan error, 2)
	for i, login := range []string{"Alice", "ALICE"} {
		service := serviceWithManager(fixture, managers[i])
		go func() {
			_, err := service.CreateUser(
				t.Context(),
				p,
				authservice.CreateUserDTO{Login: login, Confirmation: confirmation},
			)
			done <- err
		}()
	}
	for _, m := range managers {
		<-m.locked
	}
	for _, m := range managers {
		close(m.release)
	}
	a, b := <-done, <-done
	require.True(
		t,
		(a == nil && errors.Is(b, auth.ErrLoginConflict)) || (b == nil && errors.Is(a, auth.ErrLoginConflict)),
	)
}

// Each clock parks after lockRows validated its caller but before cleanup sees
// expiry. Thus both real Authenticate transactions own their own session rows.
func TestAuthenticateConcurrentExpiryCleanup(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	done := make(chan error, 2)
	for i := range 2 {
		user := fixture.user
		user.ID = ids.NewUserID()
		user.Login = fmt.Sprintf("operator%d", i)
		user.Role = auth.RoleOperator
		token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32))
		sid := ids.NewSessionID()
		require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
			err := fixture.repo.InsertUser(ctx, user)
			if err != nil {
				return err
			}

			return fixture.repo.InsertSession(ctx, auth.Session{
				ID:                 sid,
				UserID:             user.ID,
				TokenVerifier:      sha256.Sum256([]byte(token)),
				State:              auth.SessionStateAuthenticated,
				CredentialsVersion: 1,
				CreatedAt:          fixture.now.Add(-time.Minute),
				ExpiresAt:          fixture.now.Add(time.Hour),
				IdleExpiresAt:      fixture.now.Add(time.Second),
			})
		}))
		calls := 0
		service := authservice.New(authservice.Params{
			Settings:  fixture.repo,
			Users:     fixture.repo,
			Sessions:  fixture.repo,
			TOTP:      fixture.repo,
			Manager:   fixture.manager,
			Hasher:    fixture.hash,
			Codes:     authcrypto.NewTOTPCodes(),
			Protector: protector{},
			SignerID:  fixture.signerID,
			Now: func() time.Time {
				calls++
				if calls == 1 {
					return fixture.now
				}
				ready <- struct{}{}
				<-release

				return fixture.now.Add(time.Second)
			},
			Config: authservice.Config{},
		})
		go func() {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, err := service.Authenticate(ctx, token, false)
			done <- err
		}()
	}
	<-ready
	<-ready
	close(release)
	require.NoError(t, <-done)
	require.NoError(t, <-done)
}
