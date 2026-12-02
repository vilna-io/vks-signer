package auth_service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

// PendingOwner contains only a verifier; plaintext never crosses the repository port.
type PendingOwner struct {
	UserID       auth.UserID
	PasswordHash string
	ExpiresAt    time.Time
}

// InitialOwnerNeeded validates the durable sentinel and its referenced owner.
// Missing or inconsistent state requires explicit local recovery.
func (s *Service) InitialOwnerNeeded(ctx context.Context) (bool, error) {
	var needed bool
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		settings, err := s.repo.LockSettings(ctx, false)
		if err != nil {
			return operationError("owner provisioning", err)
		}
		needed, err = s.ownerProvisioningState(ctx, settings)

		return operationError("owner provisioning", err)
	})

	return needed, operationError("initial owner state", err)
}
func (s *Service) ownerProvisioningState(ctx context.Context, settings auth.Settings) (bool, error) {
	switch settings.InitializationState {
	case auth.InitializationFreshPending:
		return true, nil
	case auth.InitializationLegacyPending:
		return false, auth.ErrStateConflict
	case auth.InitializationProvisioned:
		return false, s.verifyProvisionedOwner(ctx, settings)
	default:
		return false, fmt.Errorf("unknown initialization marker: %w", auth.ErrStateConflict)
	}
}

// PrepareFreshOwner performs randomness and password hashing outside the
// provisioning transaction. The caller owns and must destroy the password.
func (s *Service) PrepareFreshOwner(ctx context.Context) (PendingOwner, *secretbuf.Buf, error) {
	err := s.config.Validate()
	if err != nil {
		return PendingOwner{}, nil, operationError("prepare owner", err)
	}
	id, err := ids.NewUserID()
	if err != nil {
		return PendingOwner{}, nil, operationError("prepare owner", err)
	}
	raw := secretbuf.New(tokenBytes)
	defer raw.Zero()
	_, err = rand.Read(raw.Bytes())
	if err != nil {
		return PendingOwner{}, nil, operationError("prepare owner", err)
	}
	password := secretbuf.New(base64.RawURLEncoding.EncodedLen(tokenBytes))
	base64.RawURLEncoding.Encode(password.Bytes(), raw.Bytes())
	hash, err := s.hasher.Hash(ctx, password.Bytes())
	if err != nil {
		password.Zero()

		return PendingOwner{}, nil, operationError("prepare owner", err)
	}

	return PendingOwner{
		UserID:       id,
		PasswordHash: hash,
		ExpiresAt:    s.now().UTC().Add(s.config.TempPasswordTTL),
	}, password, nil
}

// ProvisionFreshOwner returns true only after a successful commit. An unknown
// commit outcome never authorizes publication of the candidate's password.
func (s *Service) ProvisionFreshOwner(ctx context.Context, candidate PendingOwner) (bool, error) {
	now := s.now().UTC()
	validationErr := validatePendingOwner(candidate, now)
	if validationErr != nil {
		return false, validationErr
	}

	var won bool
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		var provisionErr error
		won, provisionErr = s.provisionOwnerLocked(ctx, candidate)

		return provisionErr
	})

	return won && err == nil, operationError("provision initial owner", err)
}

func (s *Service) provisionOwnerLocked(ctx context.Context, candidate PendingOwner) (bool, error) {
	settings, err := s.repo.LockSettings(ctx, true)
	if err != nil {
		return false, operationError("lock owner settings", err)
	}
	needed, err := s.ownerProvisioningState(ctx, settings)
	if err != nil || !needed {
		return false, err
	}
	now := s.now().UTC()
	err = validatePendingOwner(candidate, now)
	if err != nil {
		return false, err
	}
	user := auth.User{
		HasTOTP:            false,
		ID:                 candidate.UserID,
		Login:              "owner",
		Role:               auth.RoleOwner,
		State:              auth.UserPending,
		PasswordPHC:        candidate.PasswordHash,
		TemporaryExpiresAt: &candidate.ExpiresAt,
		CredentialsVersion: 1,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	err = s.repo.InsertUser(ctx, user)
	if err != nil {
		return false, operationError("insert initial owner", err)
	}
	settings.InitializationState = auth.InitializationProvisioned
	settings.InitialOwnerID = candidate.UserID
	settings.ProvisionedAt = &now
	err = s.repo.UpdateSettings(ctx, settings)
	if err != nil {
		return false, operationError("mark owner provisioned", err)
	}

	return true, nil
}

func validatePendingOwner(candidate PendingOwner, now time.Time) error {
	if len(candidate.PasswordHash) > 512 || candidate.PasswordHash == "" || candidate.UserID.IsZero() ||
		!candidate.ExpiresAt.After(now) {
		return auth.ErrInvalidInput
	}

	return nil
}

func (s *Service) verifyProvisionedOwner(ctx context.Context, settings auth.Settings) error {
	if settings.ProvisionedAt == nil || settings.InitialOwnerID.IsZero() {
		return auth.ErrStateConflict
	}
	users, err := s.repo.LockUsers(ctx, []auth.UserID{settings.InitialOwnerID})
	if err != nil {
		return operationError("owner state", err)
	}
	if len(users) != 1 || users[0].Role != auth.RoleOwner ||
		(users[0].State != auth.UserPending && users[0].State != auth.UserActive) {
		return auth.ErrStateConflict
	}

	return nil
}
