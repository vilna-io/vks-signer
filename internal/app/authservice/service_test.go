package authservice_test

import (
	"context"
	"crypto/sha256"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/authcrypto"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/view"
)

type passwordHasher struct{ verified, release chan struct{} }

func (*passwordHasher) Hash(_ context.Context, p []byte) (string, error) {
	return "test:" + string(p), nil
}
func (h *passwordHasher) Verify(_ context.Context, phc string, password []byte) (bool, error) {
	verified := phc == "test:"+string(password)
	if h.verified != nil {
		close(h.verified)
		<-h.release
	}

	return verified, nil
}
func (*passwordHasher) VerifyDummy(context.Context, []byte) error { return nil }

type protector struct{}

func (protector) SealTOTP(_ context.Context, _ auth.TOTPBinding, p []byte) ([]byte, error) {
	return append([]byte(nil), p...), nil
}
func (protector) OpenTOTP(_ context.Context, _ auth.TOTPBinding, p []byte) (*secret.Buf, error) {
	return secret.WrapBuf(append([]byte(nil), p...)), nil
}

type fixture struct {
	service  *authservice.Service
	repo     *postgres.AuthRepo
	manager  *postgres.Manager
	now      time.Time
	user     auth.User
	hash     *passwordHasher
	signerID ids.SignerID

	announcedMu sync.Mutex
	announced   []auth.UserID
}

func setup(t *testing.T, state auth.UserState, policy auth.Policy) *fixture {
	t.Helper()
	db := pgtest.New(t, "../../../database/postgres/migrations")
	database := postgres.NewHandle(db.Pool(t))
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	fixture := &fixture{
		repo:    repo,
		manager: manager,
		now:     time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC),
		hash:    &passwordHasher{},
	}
	uid := ids.NewUserID()
	signer := ids.NewSignerID()
	fixture.signerID = signer
	fixture.user = auth.User{
		ID:                 uid,
		Login:              "Owner",
		Role:               auth.RoleOwner,
		State:              state,
		PasswordPHC:        "test:temporary",
		CredentialsVersion: 1,
		CreatedAt:          fixture.now,
		UpdatedAt:          fixture.now,
	}
	if state == auth.UserStatePending {
		expiry := fixture.now.Add(24 * time.Hour)
		fixture.user.TemporaryExpiresAt = null.From(expiry)
	}
	require.NoError(t, manager.Do(t.Context(), func(ctx context.Context) error {
		inputErr1 := repo.InsertUser(ctx, fixture.user)
		if inputErr1 != nil {
			return inputErr1
		}
		settings, err := repo.LockSettings(ctx, true)
		if err != nil {
			return err
		}
		settings.Policy = policy

		return repo.UpdateSettings(ctx, settings)
	}))
	fixture.service = authservice.New(authservice.Params{
		Settings:  repo,
		Users:     repo,
		Sessions:  repo,
		TOTP:      repo,
		Manager:   manager,
		Hasher:    fixture.hash,
		Codes:     authcrypto.NewTOTPCodes(),
		Protector: protector{},
		SignerID:  signer,
		Now:       func() time.Time { return fixture.now },
		Config: authservice.Config{
			TempPasswordTTL:   24 * time.Hour,
			SessionTTL:        12 * time.Hour,
			SessionIdleTTL:    30 * time.Minute,
			LimitedSessionTTL: 10 * time.Minute,
			TOTPDraftTTL:      5 * time.Minute,
		},
		OwnerActivated: func(userID auth.UserID, _ int64) {
			fixture.announcedMu.Lock()
			defer fixture.announcedMu.Unlock()

			fixture.announced = append(fixture.announced, userID)
		},
	})

	return fixture
}
func (f *fixture) login(t *testing.T) view.AuthIssuedSessionView {
	t.Helper()
	v, err := f.service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "owner", Password: []byte("temporary")},
	)
	require.NoError(t, err)

	return v
}
func (f *fixture) principal(t *testing.T, token string) auth.Principal {
	t.Helper()
	p, err := f.service.Authenticate(t.Context(), token, false)
	require.NoError(t, err)

	return p
}
func setupCode(t *testing.T, v view.AuthTOTPSetupView, now time.Time) string {
	t.Helper()
	u, err := url.Parse(v.URI)
	require.NoError(t, err)
	code, err := totp.GenerateCode(u.Query().Get("secret"), now)
	require.NoError(t, err)

	return code
}
func proof(v view.AuthTOTPSetupView, code string) *authservice.SetupProof {
	return &authservice.SetupProof{SetupID: ids.GenerationID(v.SetupID), Code: code}
}

// Removing transition-specific expiry or revocation must break these flows.
func TestSessionFlows(t *testing.T) {
	t.Parallel()
	t.Run("pending activation rotates token", func(t *testing.T) {
		t.Parallel()
		fixture := setup(t, auth.UserStatePending, auth.PolicyOptional)
		v := fixture.login(t)
		require.Equal(t, "activation_required", v.Session.Flow.State)
		p := fixture.principal(t, v.Token)
		_, err := fixture.service.Activate(t.Context(), p, authservice.ActivateDTO{Password: []byte("temporary")})
		require.Error(t, err)
		require.Empty(t, fixture.announced, "a refused activation announces nothing")
		login := "NewOwner"
		activated, err := fixture.service.Activate(
			t.Context(),
			p,
			authservice.ActivateDTO{Login: null.From(login), Password: []byte("new permanent password")},
		)
		require.NoError(t, err)
		require.Equal(t, "authenticated", activated.Session.Flow.State)
		require.Equal(t, []auth.UserID{fixture.user.ID}, fixture.announced,
			"an owner's committed activation is announced once")
		require.NotEqual(t, v.Token, activated.Token)
		_, err = fixture.service.Authenticate(t.Context(), v.Token, false)
		require.ErrorIs(t, err, auth.ErrUnauthorized)
		_, err = fixture.service.CreateSession(
			t.Context(),
			authservice.CreateSessionDTO{Login: login, Password: []byte("new permanent password")},
		)
		require.NoError(t, err)
	})
	t.Run("required activation is atomic", func(t *testing.T) {
		t.Parallel()
		fixture := setup(t, auth.UserStatePending, auth.PolicyRequired)
		v := fixture.login(t)
		p := fixture.principal(t, v.Token)
		_, err := fixture.service.Activate(
			t.Context(),
			p,
			authservice.ActivateDTO{Password: []byte("new permanent password")},
		)
		require.ErrorIs(t, err, auth.ErrPolicyInvalid)
		draft, err := fixture.service.CreateTOTPSetup(t.Context(), p)
		require.NoError(t, err)
		out, err := fixture.service.Activate(
			t.Context(),
			p,
			authservice.ActivateDTO{
				Password: []byte("new permanent password"),
				TOTP:     proof(draft, setupCode(t, draft, fixture.now)),
			},
		)
		require.NoError(t, err)
		require.Equal(t, "authenticated", out.Session.Flow.State)
		login, err := fixture.service.CreateSession(
			t.Context(),
			authservice.CreateSessionDTO{Login: "owner", Password: []byte("new permanent password")},
		)
		require.NoError(t, err)
		require.Equal(t, "totp_required", login.Session.Flow.State)
	})
	t.Run("setup restriction survives policy relaxation", func(t *testing.T) {
		t.Parallel()
		fixture := setup(t, auth.UserStateActive, auth.PolicyRequired)
		v := fixture.login(t)
		require.Equal(t, "totp_setup_required", v.Session.Flow.State)
		p := fixture.principal(t, v.Token)
		require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
			settings, err := fixture.repo.LockSettings(ctx, true)
			if err != nil {
				return err
			}
			settings.Policy = auth.PolicyOptional
			settings.PolicyVersion++

			return fixture.repo.UpdateSettings(ctx, settings)
		}))
		require.ErrorIs(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
			_, err := fixture.service.Authorize(ctx, p, auth.ActionReadWork, nil)

			return err
		}), auth.ErrForbidden)
		draft, err := fixture.service.CreateTOTPSetup(t.Context(), p)
		require.NoError(t, err)
		out, err := fixture.service.ConfirmTOTPSetup(
			t.Context(),
			p,
			authservice.ConfirmSetupDTO{SetupProof: *proof(draft, setupCode(t, draft, fixture.now))},
		)
		require.NoError(t, err)
		require.NotNil(t, out)
		require.Equal(t, "authenticated", out.Session.Flow.State)
	})
}
func TestSessionTimeAndActivity(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	v := fixture.login(t)
	p := fixture.principal(t, v.Token)
	initial := v.Session.IdleExpiresAt
	fixture.now = fixture.now.Add(5 * time.Minute)
	current, err := fixture.service.Current(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, initial, current.IdleExpiresAt)
	_, err = fixture.service.Authenticate(t.Context(), v.Token, false)
	require.NoError(t, err)
	current, err = fixture.service.Current(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, initial, current.IdleExpiresAt)
	_, err = fixture.service.Authenticate(t.Context(), v.Token, true)
	require.NoError(t, err)
	current, err = fixture.service.Current(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, fixture.now.Add(30*time.Minute), current.IdleExpiresAt)
	fixture.now = current.IdleExpiresAt
	_, err = fixture.service.Authenticate(t.Context(), v.Token, true)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	require.ErrorIs(t, fixture.service.Logout(t.Context(), p), auth.ErrUnauthorized)
	fresh := fixture.login(t)
	currentPrincipal := fixture.principal(t, fresh.Token)
	require.NoError(t, fixture.service.Logout(t.Context(), currentPrincipal))
	_, err = fixture.service.Authenticate(t.Context(), fresh.Token, true)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, found, err := fixture.repo.GetSessionByVerifier(t.Context(), sha256.Sum256([]byte(fresh.Token)))
	require.NoError(t, err)
	require.False(t, found)
}
func TestTOTPGenerationIsolation(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	a := fixture.login(t)
	b := fixture.login(t)
	principalA := fixture.principal(t, a.Token)
	principalB := fixture.principal(t, b.Token)
	draftB, err := fixture.service.CreateTOTPSetup(t.Context(), principalB)
	require.NoError(t, err)
	old, err := fixture.service.CreateTOTPSetup(t.Context(), principalA)
	require.NoError(t, err)
	draft, err := fixture.service.CreateTOTPSetup(t.Context(), principalA)
	require.NoError(t, err)
	_, found, err := fixture.repo.GetDraft(
		t.Context(),
		principalB.SessionID(),
		ids.GenerationID(draftB.SetupID),
	)
	require.NoError(t, err)
	require.True(t, found)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		principalA,
		authservice.ConfirmSetupDTO{
			SetupProof:   *proof(old, setupCode(t, old, fixture.now)),
			Confirmation: &confirmation,
		},
	)
	require.ErrorIs(t, err, auth.ErrStateConflict)
	require.ErrorIs(t, err, errorz.AuthStateConflict, "a state conflict is the authentication state's, publicly")
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		principalB,
		authservice.ConfirmSetupDTO{
			SetupProof:   *proof(draft, setupCode(t, draft, fixture.now)),
			Confirmation: &confirmation,
		},
	)
	require.ErrorIs(t, err, auth.ErrStateConflict)
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		principalA,
		authservice.ConfirmSetupDTO{
			SetupProof:   *proof(draft, setupCode(t, draft, fixture.now.Add(30*time.Second))),
			Confirmation: &confirmation,
		},
	)
	require.NoError(t, err)
	login := fixture.login(t)
	require.Equal(t, "totp_required", login.Session.Flow.State)
	p := fixture.principal(t, login.Token)
	_, err = fixture.service.VerifyTOTP(t.Context(), p, setupCode(t, draft, fixture.now))
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	fixture.now = fixture.now.Add(time.Minute)
	out, err := fixture.service.VerifyTOTP(t.Context(), p, setupCode(t, draft, fixture.now))
	require.NoError(t, err)
	require.Equal(t, "authenticated", out.Session.Flow.State)
}

// A failed replacement must preserve the original factor and leave its code
// usable, while a committed personal change revokes every session and draft.
func TestPersonalChangesRevokeAll(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	v := fixture.login(t)
	p := fixture.principal(t, v.Token)
	original, err := fixture.service.CreateTOTPSetup(t.Context(), p)
	require.NoError(t, err)
	password := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		p,
		authservice.ConfirmSetupDTO{
			SetupProof:   *proof(original, setupCode(t, original, fixture.now)),
			Confirmation: &password,
		},
	)
	require.NoError(t, err)
	fixture.now = fixture.now.Add(30 * time.Second)
	login := fixture.login(t)
	limited := fixture.principal(t, login.Token)
	full, err := fixture.service.VerifyTOTP(t.Context(), limited, setupCode(t, original, fixture.now))
	require.NoError(t, err)
	p = fixture.principal(t, full.Token)
	other := fixture.login(t)
	otherPrincipal := fixture.principal(t, other.Token)
	require.Equal(t, auth.SessionStateTOTPRequired, otherPrincipal.State())
	replacement, err := fixture.service.CreateTOTPSetup(t.Context(), p)
	require.NoError(t, err)
	fixture.now = fixture.now.Add(30 * time.Second)
	oldCode := setupCode(t, original, fixture.now)
	confirmation := auth.Confirmation{Kind: auth.ConfirmationKindTOTP, Code: oldCode}
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		p,
		authservice.ConfirmSetupDTO{SetupProof: *proof(replacement, "invalid"), Confirmation: &confirmation},
	)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	active, _, err := fixture.repo.GetActiveTOTP(t.Context(), fixture.user.ID)
	require.NoError(t, err)
	require.Equal(t, original.SetupID, active.GenerationID.UUID())
	// A correct new proof plus a wrong current factor also rolls back the new step.
	wrong := auth.Confirmation{Kind: auth.ConfirmationKindTOTP, Code: "invalid"}
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		p,
		authservice.ConfirmSetupDTO{
			SetupProof:   *proof(replacement, setupCode(t, replacement, fixture.now)),
			Confirmation: &wrong,
		},
	)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		p,
		authservice.ConfirmSetupDTO{
			SetupProof:   *proof(replacement, setupCode(t, replacement, fixture.now)),
			Confirmation: &confirmation,
		},
	)
	require.NoError(t, err)
	for _, token := range []string{full.Token, other.Token} {
		_, err = fixture.service.Authenticate(t.Context(), token, false)
		require.ErrorIs(t, err, auth.ErrUnauthorized)
	}
	_, found, err := fixture.repo.GetDraft(t.Context(), p.SessionID(), ids.GenerationID(replacement.SetupID))
	require.NoError(t, err)
	require.False(t, found)
	fixture.now = fixture.now.Add(30 * time.Second)
	login = fixture.login(t)
	limited = fixture.principal(t, login.Token)
	full, err = fixture.service.VerifyTOTP(t.Context(), limited, setupCode(t, replacement, fixture.now))
	require.NoError(t, err)
	p = fixture.principal(t, full.Token)
	fixture.now = fixture.now.Add(30 * time.Second)
	require.NoError(
		t,
		fixture.service.ChangePassword(
			t.Context(),
			p,
			authservice.ChangePasswordDTO{
				Password: []byte("updated permanent password"),
				Confirmation: auth.Confirmation{
					Kind: auth.ConfirmationKindTOTP,
					Code: setupCode(t, replacement, fixture.now),
				},
			},
		),
	)
	_, err = fixture.service.Authenticate(t.Context(), full.Token, true)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	login, err = fixture.service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "owner", Password: []byte("updated permanent password")},
	)
	require.NoError(t, err)
	limited = fixture.principal(t, login.Token)
	fixture.now = fixture.now.Add(30 * time.Second)
	full, err = fixture.service.VerifyTOTP(t.Context(), limited, setupCode(t, replacement, fixture.now))
	require.NoError(t, err)
	p = fixture.principal(t, full.Token)
	fixture.now = fixture.now.Add(30 * time.Second)
	require.NoError(
		t,
		fixture.service.DisableTOTP(
			t.Context(),
			p,
			auth.Confirmation{Kind: auth.ConfirmationKindTOTP, Code: setupCode(t, replacement, fixture.now)},
		),
	)
	_, found, err = fixture.repo.GetActiveTOTP(t.Context(), fixture.user.ID)
	require.NoError(t, err)
	require.False(t, found)
	_, err = fixture.service.Authenticate(t.Context(), full.Token, false)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
}
func TestPendingExpiryAtEveryStep(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"login", "authenticate", "current", "setup", "activate"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			fixture := setup(t, auth.UserStatePending, auth.PolicyOptional)
			v := fixture.login(t)
			p := fixture.principal(t, v.Token)
			fixture.now = fixture.user.TemporaryExpiresAt.Val
			var err error
			switch operation {
			case "login":
				_, err = fixture.service.CreateSession(
					t.Context(),
					authservice.CreateSessionDTO{Login: "owner", Password: []byte("temporary")},
				)
			case "authenticate":
				_, err = fixture.service.Authenticate(t.Context(), v.Token, true)
			case "current":
				_, err = fixture.service.Current(t.Context(), p)
			case "setup":
				_, err = fixture.service.CreateTOTPSetup(t.Context(), p)
			case "activate":
				_, err = fixture.service.Activate(
					t.Context(),
					p,
					authservice.ActivateDTO{Password: []byte("new permanent password")},
				)
			default:
				t.Fatal("unknown operation")
			}
			require.ErrorIs(t, err, auth.ErrUnauthorized)
		})
	}
}
func TestOperatorCannotRenameOnActivation(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStatePending, auth.PolicyOptional)
	require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		fixture.user.Role = auth.RoleOperator

		return fixture.repo.UpdateUser(ctx, fixture.user)
	}))
	v := fixture.login(t)
	p := fixture.principal(t, v.Token)
	login := "other"
	_, err := fixture.service.Activate(
		t.Context(),
		p,
		authservice.ActivateDTO{Login: null.From(login), Password: []byte("new permanent password")},
	)
	require.ErrorIs(t, err, auth.ErrForbidden)
}
func TestDraftExpiryLogoutAndReset(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"expiry", "logout", "reset"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
			v := fixture.login(t)
			p := fixture.principal(t, v.Token)
			draft, err := fixture.service.CreateTOTPSetup(t.Context(), p)
			require.NoError(t, err)
			switch operation {
			case "expiry":
				fixture.now = draft.ExpiresAt
			case "logout":
				require.NoError(t, fixture.service.Logout(t.Context(), p))
			case "reset":
				reset(t, fixture)
			default:
				t.Fatal("unknown operation")
			}
			confirmation := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("temporary")}
			_, err = fixture.service.ConfirmTOTPSetup(
				t.Context(),
				p,
				authservice.ConfirmSetupDTO{
					SetupProof:   *proof(draft, setupCode(t, draft, fixture.now)),
					Confirmation: &confirmation,
				},
			)
			if operation == "expiry" {
				require.ErrorIs(t, err, auth.ErrStateConflict)
			} else {
				require.ErrorIs(t, err, auth.ErrUnauthorized)
			}
		})
	}
}

func TestTemporaryPasswordBoundsAndEquality(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStatePending, auth.PolicyOptional)
	temporary := []byte("a temporary password")
	require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		fixture.user.PasswordPHC = "test:" + string(temporary)

		return fixture.repo.UpdateUser(ctx, fixture.user)
	}))
	issued, err := fixture.service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "owner", Password: temporary},
	)
	require.NoError(t, err)
	p := fixture.principal(t, issued.Token)
	_, err = fixture.service.Activate(t.Context(), p, authservice.ActivateDTO{Password: temporary})
	require.ErrorIs(t, err, auth.ErrPasswordInvalid)
	require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		fixture.user.PasswordPHC = "test:x"

		return fixture.repo.UpdateUser(ctx, fixture.user)
	}))
	_, err = fixture.service.CreateSession(
		t.Context(),
		authservice.CreateSessionDTO{Login: "owner", Password: []byte("x")},
	)
	require.NoError(t, err)
}
func TestActivityCapsAtAbsoluteExpiry(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	v := fixture.login(t)
	p := fixture.principal(t, v.Token)
	for range 28 {
		fixture.now = fixture.now.Add(25 * time.Minute)
		_, err := fixture.service.Authenticate(t.Context(), v.Token, true)
		require.NoError(t, err)
	}
	current, err := fixture.service.Current(t.Context(), p)
	require.NoError(t, err)
	require.Equal(t, v.Session.ExpiresAt, current.IdleExpiresAt)
	fixture.now = v.Session.ExpiresAt
	_, err = fixture.service.Authenticate(t.Context(), v.Token, true)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
}

// A forged flow snapshot cannot skip the full session's password confirmation.
func TestForgedFlowCannotSkipConfirmation(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	issued := fixture.login(t)
	principal := fixture.principal(t, issued.Token)
	draft, err := fixture.service.CreateTOTPSetup(t.Context(), principal)
	require.NoError(t, err)
	forged, err := auth.NewPrincipal(
		auth.Session{
			ID:                 principal.SessionID(),
			UserID:             principal.UserID(),
			State:              auth.SessionStateTOTPSetupRequired,
			CredentialsVersion: principal.CredentialsVersion(),
		},
		fixture.user,
	)
	require.NoError(t, err)
	wrong := auth.Confirmation{Kind: auth.ConfirmationKindPassword, Password: []byte("wrong")}
	_, err = fixture.service.ConfirmTOTPSetup(
		t.Context(),
		forged,
		authservice.ConfirmSetupDTO{SetupProof: *proof(draft, setupCode(t, draft, fixture.now)), Confirmation: &wrong},
	)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
}

func TestCredentialsVersionRejectsBeforeIdleWrite(t *testing.T) {
	t.Parallel()
	fixture := setup(t, auth.UserStateActive, auth.PolicyOptional)
	issued := fixture.login(t)
	fixture.now = fixture.now.Add(5 * time.Minute)
	require.NoError(t, fixture.manager.Do(t.Context(), func(ctx context.Context) error {
		users, err := fixture.repo.LockUsers(ctx, []auth.UserID{fixture.user.ID})
		if err != nil {
			return err
		}
		user := users[0]
		user.CredentialsVersion++

		return fixture.repo.UpdateUser(ctx, user)
	}))
	_, err := fixture.service.Authenticate(t.Context(), issued.Token, true)
	require.ErrorIs(t, err, auth.ErrUnauthorized)
	row, found, err := fixture.repo.GetSessionByVerifier(t.Context(), sha256.Sum256([]byte(issued.Token)))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, issued.Session.IdleExpiresAt, row.IdleExpiresAt)
}
