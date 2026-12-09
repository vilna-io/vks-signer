package authservice

import (
	"context"

	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/view"
)

func (s *Service) runGetSettings(ctx context.Context, p auth.Principal) (view.AuthSettingsView, error) {
	snapshot, err := s.ownerSnapshot(ctx, p)
	if err != nil {
		return view.AuthSettingsView{}, err
	}

	return view.AuthSettingsView{TOTPPolicy: string(snapshot.settings.Policy)}, nil
}

func (s *Service) runUpdatePolicy(
	ctx context.Context,
	p auth.Principal,
	policy auth.Policy,
	confirmation *auth.Confirmation,
) (view.AuthSettingsView, error) {
	snapshot, err := s.ownerSnapshot(ctx, p)
	if err != nil {
		return view.AuthSettingsView{}, err
	}
	if !policy.IsValid() {
		return view.AuthSettingsView{}, auth.ErrInvalidInput
	}
	if snapshot.settings.Policy != policy {
		if confirmation == nil {
			return view.AuthSettingsView{}, auth.ErrUnauthorized
		}
		err = s.verifyConfirmation(ctx, snapshot, *confirmation)
		if err != nil {
			return view.AuthSettingsView{}, err
		}
	}
	changed := false
	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		changed, txErr = s.updatePolicyLocked(ctx, p, policy, confirmation, snapshot)

		return txErr
	})
	if err != nil {
		return view.AuthSettingsView{}, operationError("update policy", err)
	}
	if changed {
		log.Ctx(ctx).Info().Str("policy", string(policy)).Msg("auth TOTP policy changed")
	}

	return view.AuthSettingsView{TOTPPolicy: string(policy)}, nil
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
	settings.ApplyPolicy(policy)
	err := s.settings.UpdateSettings(ctx, settings)
	if err != nil {
		return operationError("UpdateSettings", err)
	}
	if policy == auth.PolicyDisabled {
		err = s.totp.DeleteAllTOTP(ctx)
		if err != nil {
			return operationError("DeleteAllTOTP", err)
		}
	}
	if policy == auth.PolicyDisabled || policy == auth.PolicyRequired {
		err = s.sessions.DeleteAllSessions(ctx)
		if err != nil {
			return operationError("DeleteAllSessions", err)
		}
	}

	return nil
}
