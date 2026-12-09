// Package authtest supplies current rows to the production authorizer for business unit tests.
package authtest

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// Rows embeds only the unsupported portion of the four auth repositories.
// Unsupported calls panic; the four authorization reads below select explicit
// fixture identifiers.
type Rows struct {
	authservice.SettingsRepository
	authservice.UserRepository
	authservice.SessionRepository
	authservice.TOTPRepository

	User     auth.User
	Session  *auth.Session
	Settings auth.Settings
}

// Repository is the four auth ports one test value serves.
type Repository interface {
	authservice.SettingsRepository
	authservice.UserRepository
	authservice.SessionRepository
	authservice.TOTPRepository
}

// NewAuthorizer composes the production authorizer over one repository value
// that serves the four auth ports.
func NewAuthorizer(repo Repository, manager authservice.Manager, now func() time.Time) *authservice.Service {
	return authservice.New(authservice.Params{
		Settings:  repo,
		Users:     repo,
		Sessions:  repo,
		TOTP:      repo,
		Manager:   manager,
		Hasher:    nil,
		Codes:     nil,
		Protector: nil,
		SignerID:  ids.SignerID{},
		Now:       now,
		Config: authservice.Config{
			TempPasswordTTL:   0,
			SessionTTL:        0,
			SessionIdleTTL:    0,
			LimitedSessionTTL: 0,
			TOTPDraftTTL:      0,
		},
		OwnerActivated: nil,
	})
}

func NewRows(tb testing.TB, now func() time.Time) (*Rows, auth.Principal, func() time.Time) {
	tb.Helper()
	clock := now
	if clock == nil {
		clock = time.Now
	}
	instant := clock()
	user := auth.User{
		ID:                 ids.UserID(uuid.New()),
		Login:              "fixture-owner",
		Role:               auth.RoleOwner,
		State:              auth.UserStateActive,
		CredentialsVersion: 1,
		HasTOTP:            false,
		PasswordPHC:        "",
		TemporaryExpiresAt: null.Null[time.Time]{},
		CreatedAt:          instant,
		UpdatedAt:          instant,
	}
	session := auth.Session{
		TokenVerifier:      [32]byte{},
		ID:                 ids.SessionID(uuid.New()),
		UserID:             user.ID,
		State:              auth.SessionStateAuthenticated,
		CredentialsVersion: 1,
		CreatedAt:          instant,
		ExpiresAt:          instant.Add(365 * 24 * time.Hour),
		IdleExpiresAt:      instant.Add(365 * 24 * time.Hour),
	}
	principal, err := auth.NewPrincipal(session, user)
	if err != nil {
		tb.Fatal(err)
	}
	rows := &Rows{
		SettingsRepository: nil,
		UserRepository:     nil,
		SessionRepository:  nil,
		TOTPRepository:     nil,
		User:               user,
		Session:            &session,
		Settings: auth.Settings{
			Policy:              auth.PolicyOptional,
			InitializationState: auth.InitializationStateProvisioned,
			InitialOwnerID:      user.ID,
			ProvisionedAt:       null.From(instant),
			PolicyVersion:       1,
		},
	}

	return rows, principal, clock
}

func (r *Rows) LockSettings(context.Context, bool) (auth.Settings, error) { return r.Settings, nil }
func (r *Rows) LockUsers(_ context.Context, userIDs []auth.UserID) ([]auth.User, error) {
	result := []auth.User{}
	for _, id := range userIDs {
		if id == r.User.ID {
			result = append(result, r.User)
		}
	}

	return result, nil
}
func (r *Rows) LockSession(_ context.Context, id auth.SessionID) (*auth.Session, bool, error) {
	if r.Session == nil || r.Session.ID != id {
		return nil, false, nil
	}
	copied := *r.Session

	return &copied, true, nil
}

// GetActiveTOTP answers that the fixture has no configured active second factor.
func (*Rows) GetActiveTOTP(context.Context, auth.UserID) (*auth.TOTP, bool, error) {
	return nil, false, nil
}

// SeedPostgres seeds authentication rows and creates a principal using the live
// fixture's transaction manager. It does not create bearer credentials or alter worker wiring.
func SeedPostgres(
	tb testing.TB,
	database postgres.Handle,
	manager *postgres.Manager,
	now func() time.Time,
) (*postgres.AuthRepo, auth.Principal) {
	tb.Helper()
	instant := now()
	user := auth.User{
		ID:                 ids.UserID(uuid.New()),
		Login:              "fixture-owner",
		Role:               auth.RoleOwner,
		State:              auth.UserStateActive,
		CredentialsVersion: 1,
		PasswordPHC:        "fixture",
		CreatedAt:          instant,
		UpdatedAt:          instant,
		HasTOTP:            false,
		TemporaryExpiresAt: null.Null[time.Time]{},
	}
	session := auth.Session{
		ID:                 ids.SessionID(uuid.New()),
		UserID:             user.ID,
		State:              auth.SessionStateAuthenticated,
		CredentialsVersion: 1,
		CreatedAt:          instant,
		ExpiresAt:          instant.Add(time.Hour),
		IdleExpiresAt:      instant.Add(time.Hour),
		TokenVerifier:      sha256.Sum256([]byte(uuid.NewString())),
	}
	repo := postgres.NewAuthRepo(database)
	err := manager.Do(tb.Context(), func(ctx context.Context) error {
		_, lockErr := repo.LockSettings(ctx, false)
		if lockErr != nil {
			return werr.Wrapf(lockErr, "locking fixture authentication settings")
		}
		insertErr := repo.InsertUser(ctx, user)
		if insertErr != nil {
			return werr.Wrapf(insertErr, "inserting fixture auth user")
		}

		return repo.InsertSession(ctx, session)
	})
	if err != nil {
		tb.Fatal(err)
	}
	principal, err := auth.NewPrincipal(session, user)
	if err != nil {
		tb.Fatal(err)
	}

	return repo, principal
}
