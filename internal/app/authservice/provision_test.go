package authservice_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

func TestProvisionFreshOwnerIsOneDurableTransition(t *testing.T) {
	t.Parallel()
	db := pgtest.New(t, "../../../database/postgres/migrations")
	pool := db.Pool(t)
	database := postgres.NewDatabase(pool)
	repo := postgres.NewAuthRepo(database)
	manager := postgres.NewManager(database)
	now := time.Now().UTC()
	signer := ids.NewSignerID()
	service := authservice.New(authservice.Params{
		Settings:  repo,
		Users:     repo,
		Sessions:  repo,
		TOTP:      repo,
		Manager:   manager,
		Hasher:    &passwordHasher{},
		Codes:     nil,
		Protector: nil,
		SignerID:  signer,
		Now:       func() time.Time { return now },
		Config: authservice.Config{
			TempPasswordTTL:   24 * time.Hour,
			SessionTTL:        12 * time.Hour,
			SessionIdleTTL:    30 * time.Minute,
			LimitedSessionTTL: 10 * time.Minute,
			TOTPDraftTTL:      5 * time.Minute,
		},
	})
	needed, err := service.InitialOwnerNeeded(t.Context())
	require.NoError(t, err)
	require.True(t, needed)
	var group sync.WaitGroup
	results := make(chan bool, 2)
	errs := make(chan error, 2)
	for range 2 {
		group.Go(func() {
			candidate, password, err := service.PrepareFreshOwner(t.Context())
			if err != nil {
				errs <- err

				return
			}
			defer password.Zero()
			won, err := service.ProvisionFreshOwner(t.Context(), candidate)
			results <- won
			errs <- err
		})
	}
	group.Wait()
	close(results)
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	wins := 0
	for won := range results {
		if won {
			wins++
		}
	}
	require.Equal(t, 1, wins)
	needed, err = service.InitialOwnerNeeded(t.Context())
	require.NoError(t, err)
	require.False(t, needed)
	var count int
	require.NoError(t, pool.QueryRow(t.Context(), "SELECT count(*) FROM auth_users WHERE role='owner'").Scan(&count))
	require.Equal(t, 1, count)
	settings, err := repo.GetSettings(t.Context())
	require.NoError(t, err)
	require.Equal(t, auth.InitializationStateProvisioned, settings.InitializationState)
	require.Error(t, manager.Do(t.Context(), func(ctx context.Context) error {
		settings.InitialOwnerID = ids.UserID(signer.UUID())

		return repo.UpdateSettings(ctx, settings)
	})) // FK must reject corruption.
	_, err = pool.Exec(t.Context(), "UPDATE auth_users SET role='operator' WHERE role='owner'")
	require.NoError(t, err)
	_, err = service.InitialOwnerNeeded(t.Context())
	require.Error(t, err)
}

func TestProvisionRejectsLegacyMissingAndExpired(t *testing.T) {
	t.Parallel()
	db := pgtest.New(t, "../../../database/postgres/migrations")
	pool := db.Pool(t)
	database := postgres.NewDatabase(pool)
	repo := postgres.NewAuthRepo(database)
	now := time.Now().UTC()
	service := authservice.New(authservice.Params{
		Settings:  repo,
		Users:     repo,
		Sessions:  repo,
		TOTP:      repo,
		Manager:   postgres.NewManager(database),
		Hasher:    &passwordHasher{},
		Codes:     nil,
		Protector: nil,
		SignerID:  ids.SignerID{},
		Now:       func() time.Time { return now },
		Config:    authservice.Config{TempPasswordTTL: 24 * time.Hour},
	})
	user := ids.NewUserID()
	_, err := service.ProvisionFreshOwner(
		t.Context(),
		authservice.PendingOwner{UserID: user, PasswordHash: "test:hash", ExpiresAt: now},
	)
	require.Error(t, err)
	_, err = pool.Exec(t.Context(), "UPDATE auth_settings SET initialization_state='legacy_pending'")
	require.NoError(t, err)
	_, err = service.InitialOwnerNeeded(t.Context())
	require.Error(t, err)
	_, err = service.ProvisionFreshOwner(
		t.Context(),
		authservice.PendingOwner{UserID: user, PasswordHash: "test:hash", ExpiresAt: now.Add(time.Hour)},
	)
	require.Error(t, err)
	_, err = pool.Exec(t.Context(), "DELETE FROM auth_settings")
	require.NoError(t, err)
	_, err = service.InitialOwnerNeeded(t.Context())
	require.Error(t, err)
	_, err = service.ProvisionFreshOwner(
		t.Context(),
		authservice.PendingOwner{UserID: user, PasswordHash: "test:hash", ExpiresAt: now.Add(time.Hour)},
	)
	require.Error(t, err)
}
