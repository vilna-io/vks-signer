package auth_service

import (
	"context"

	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/view"
)

func (s *Service) GetSettings(ctx context.Context, p auth.Principal) (view.AuthSettings, error) {
	snapshot, err := s.ownerSnapshot(ctx, p)
	if err != nil {
		return view.AuthSettings{}, err
	}

	return view.AuthSettings{TOTPPolicy: string(snapshot.settings.Policy)}, nil
}

func (s *Service) UpdatePolicy(
	ctx context.Context,
	p auth.Principal,
	policy auth.Policy,
	confirmation *auth.Confirmation,
) (view.AuthSettings, error) {
	snapshot, err := s.ownerSnapshot(ctx, p)
	if err != nil {
		return view.AuthSettings{}, err
	}
	if !policy.Valid() {
		return view.AuthSettings{}, auth.ErrInvalidInput
	}
	if snapshot.settings.Policy != policy {
		if confirmation == nil {
			return view.AuthSettings{}, auth.ErrUnauthorized
		}
		err = s.verifyConfirmation(ctx, snapshot, *confirmation)
		if err != nil {
			return view.AuthSettings{}, err
		}
	}
	changed := false
	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		changed, txErr = s.updatePolicyLocked(ctx, p, policy, confirmation, snapshot)

		return txErr
	})
	if err != nil {
		return view.AuthSettings{}, operationError("update policy", err)
	}
	if changed {
		log.Ctx(ctx).Info().Str("policy", string(policy)).Msg("auth TOTP policy changed")
	}

	return view.AuthSettings{TOTPPolicy: string(policy)}, nil
}

func (s *Service) updatePolicyLocked(
	ctx context.Context,
	p auth.Principal,
	policy auth.Policy,
	confirmation *auth.Confirmation,
	snapshot credentialSnapshot,
) (bool, error) {
	rows, err := s.lockRowsWithSettings(ctx, p, nil, snapshot.settings.Policy != policy)
	if err != nil {
		return false, err
	}
	err = ownerRows(rows)
	if err != nil {
		return false, err
	}
	if rows.settings.Policy == policy {
		return false, nil
	}
	if confirmation == nil || !unchanged(rows, snapshot) {
		return false, auth.ErrUnauthorized
	}
	if policy == auth.PolicyRequired && rows.active == nil {
		return false, auth.ErrPolicyInvalid
	}
	err = s.consumeConfirmation(ctx, rows, *confirmation)
	if err != nil {
		return false, err
	}
	err = s.applyPolicy(ctx, rows.settings, policy)
	if err != nil {
		return false, err
	}

	return true, nil
}

func (s *Service) applyPolicy(ctx context.Context, settings auth.Settings, policy auth.Policy) error {
	settings.Policy = policy
	settings.PolicyVersion++
	err := s.repo.UpdateSettings(ctx, settings)
	if err != nil {
		return operationError("UpdateSettings", err)
	}
	if policy == auth.PolicyDisabled {
		err = s.repo.DeleteAllTOTP(ctx)
		if err != nil {
			return operationError("DeleteAllTOTP", err)
		}
	}
	if policy == auth.PolicyDisabled || policy == auth.PolicyRequired {
		err = s.repo.DeleteAllSessions(ctx)
		if err != nil {
			return operationError("DeleteAllSessions", err)
		}
	}

	return nil
}
