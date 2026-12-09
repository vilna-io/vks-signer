package authservice

import (
	"context"
	"time"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/view"
)

type credentialSnapshot struct {
	user     auth.User
	settings auth.Settings
	active   *auth.TOTP
}

func (s *Service) snapshot(ctx context.Context, p auth.Principal) (credentialSnapshot, error) {
	var result credentialSnapshot
	err := s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		user, found, err := s.users.GetUser(ctx, p.UserID())
		if err != nil {
			return operationError("GetUser", err)
		}
		if !found || user.State == auth.UserStateDeleted || user.CredentialsVersion != p.CredentialsVersion() {
			return auth.ErrUnauthorized
		}
		settings, err := s.settings.GetSettings(ctx)
		if err != nil {
			return operationError("GetSettings", err)
		}
		active, err := s.activeFactor(ctx, user.ID)
		if err != nil {
			return err
		}
		result = credentialSnapshot{user: *user, settings: settings, active: active}

		return nil
	})

	return result, operationError("DoConsistentRead", err)
}
func unchanged(rows currentRows, snapshot credentialSnapshot) bool {
	if rows.settings.PolicyVersion != snapshot.settings.PolicyVersion ||
		rows.settings.Policy != snapshot.settings.Policy ||
		!sameCredentials(rows.user, snapshot.user) {
		return false
	}
	if rows.active == nil || snapshot.active == nil {
		return rows.active == nil && snapshot.active == nil
	}

	return rows.active.GenerationID == snapshot.active.GenerationID
}

// verifyConfirmation does the expensive password work without holding write locks.
// The exact snapshot is checked again before consuming a code or mutating credentials.
func (s *Service) verifyConfirmation(
	ctx context.Context,
	snapshot credentialSnapshot,
	confirmation auth.Confirmation,
) error {
	if snapshot.active != nil {
		if confirmation.Kind != auth.ConfirmationKindTOTP {
			return auth.ErrUnauthorized
		}

		return nil
	}
	if confirmation.Kind != auth.ConfirmationKindPassword {
		return auth.ErrUnauthorized
	}
	validationErr := auth.ValidatePasswordInput(confirmation.Password)
	if validationErr != nil {
		return operationError("ValidatePasswordInput", validationErr)
	}
	ok, err := s.hasher.Verify(ctx, snapshot.user.PasswordPHC, confirmation.Password)
	if err != nil {
		return operationError("Verify", err)
	}
	if !ok {
		return auth.ErrUnauthorized
	}

	return nil
}
func (s *Service) consumeConfirmation(ctx context.Context, rows currentRows, confirmation auth.Confirmation) error {
	if rows.active == nil {
		return nil
	}

	return s.consume(ctx, *rows.active, confirmation.Code, s.now())
}
func (s *Service) match(ctx context.Context, generation auth.TOTP, code string, now time.Time) (int64, error) {
	opened, err := s.protector.OpenTOTP(
		ctx,
		auth.TOTPBinding{SignerID: s.signerID, UserID: generation.UserID, GenerationID: generation.GenerationID},
		generation.Ciphertext,
	)
	if err != nil {
		return 0, operationError("OpenTOTP", err)
	}
	defer opened.Zero()
	step, err := s.codes.MatchStep(opened.Bytes(), code, now)
	if err != nil {
		return 0, auth.ErrUnauthorized
	}
	if generation.LastAcceptedStep.Valid && step <= generation.LastAcceptedStep.Val {
		return 0, auth.ErrUnauthorized
	}

	return step, nil
}
func (s *Service) consume(ctx context.Context, generation auth.TOTP, code string, now time.Time) error {
	step, err := s.match(ctx, generation, code, now)
	if err != nil {
		return err
	}

	return operationError("AdvanceTOTPStep", s.totp.AdvanceTOTPStep(ctx, generation.GenerationID, step))
}
func (s *Service) draft(ctx context.Context, rows currentRows, proof SetupProof) (auth.TOTP, error) {
	draft, found, err := s.totp.GetDraft(ctx, rows.session.ID, proof.SetupID)
	if err != nil {
		return auth.TOTP{}, operationError("GetDraft", err)
	}
	now := s.now()
	if !found || draft.UserID != rows.user.ID || !draft.ExpiresAt.Valid || !now.Before(draft.ExpiresAt.Val) {
		return auth.TOTP{}, auth.ErrStateConflict
	}
	step, err := s.match(ctx, *draft, proof.Code, now)
	if err != nil {
		return auth.TOTP{}, err
	}
	draft.AcceptStep(step)

	return *draft, nil
}
func (s *Service) runCreateTOTPSetup(ctx context.Context, p auth.Principal) (view.AuthTOTPSetupView, error) {
	var result view.AuthTOTPSetupView
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		result, txErr = s.createSetupLocked(ctx, p)

		return txErr
	})

	return result, operationError("Do", err)
}

func (s *Service) runActivate(
	ctx context.Context,
	p auth.Principal,
	dto ActivateDTO,
) (view.AuthIssuedSessionView, error) {
	validationErr := auth.ValidateNewPassword(dto.Password)
	if validationErr != nil {
		return view.AuthIssuedSessionView{}, operationError("ValidateNewPassword", validationErr)
	}
	if dto.Login.Valid {
		_, loginErr := auth.NormalizeLogin(dto.Login.Val)
		if loginErr != nil {
			return view.AuthIssuedSessionView{}, operationError("NormalizeLogin", loginErr)
		}
	}
	snapshot, err := s.snapshot(ctx, p)
	if err != nil {
		return view.AuthIssuedSessionView{}, err
	}
	if p.State() != auth.SessionStateActivationRequired {
		return view.AuthIssuedSessionView{}, auth.ErrStateConflict
	}
	same, err := s.hasher.Verify(ctx, snapshot.user.PasswordPHC, dto.Password)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("Verify", err)
	}
	if same {
		return view.AuthIssuedSessionView{}, auth.ErrPasswordInvalid
	}
	phc, err := s.hasher.Hash(ctx, dto.Password)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("Hash", err)
	}
	var result view.AuthIssuedSessionView
	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		result, txErr = s.activateLocked(ctx, p, dto, snapshot, phc)

		return txErr
	})

	return result, operationError("Do", err)
}

func (s *Service) runConfirmTOTPSetup(
	ctx context.Context,
	p auth.Principal,
	dto ConfirmSetupDTO,
) (*view.AuthIssuedSessionView, error) {
	snapshot, err := s.snapshot(ctx, p)
	if err != nil {
		return nil, err
	}
	if p.State() != auth.SessionStateAuthenticated && p.State() != auth.SessionStateTOTPSetupRequired {
		return nil, auth.ErrStateConflict
	}
	if p.State() == auth.SessionStateAuthenticated {
		if dto.Confirmation == nil {
			return nil, auth.ErrUnauthorized
		}
		err = s.verifyConfirmation(ctx, snapshot, *dto.Confirmation)
		if err != nil {
			return nil, err
		}
	}
	var result *view.AuthIssuedSessionView
	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		result, txErr = s.confirmSetupLocked(ctx, p, dto, snapshot)

		return txErr
	})

	return result, operationError("Do", err)
}
func (s *Service) runChangePassword(ctx context.Context, p auth.Principal, dto ChangePasswordDTO) error {
	validationErr := auth.ValidateNewPassword(dto.Password)
	if validationErr != nil {
		return operationError("ValidateNewPassword", validationErr)
	}
	snapshot, err := s.snapshot(ctx, p)
	if err != nil {
		return err
	}
	err = s.verifyConfirmation(ctx, snapshot, dto.Confirmation)
	if err != nil {
		return err
	}
	phc, err := s.hasher.Hash(ctx, dto.Password)
	if err != nil {
		return operationError("Hash", err)
	}

	return operationError("Do", s.manager.Do(
		ctx,
		func(ctx context.Context) error { return s.changePasswordLocked(ctx, p, dto, snapshot, phc) },
	))
}
func (s *Service) runDisableTOTP(ctx context.Context, p auth.Principal, confirmation auth.Confirmation) error {
	snapshot, err := s.snapshot(ctx, p)
	if err != nil {
		return err
	}
	err = s.verifyConfirmation(ctx, snapshot, confirmation)
	if err != nil {
		return err
	}

	return operationError("Do", s.manager.Do(
		ctx,
		func(ctx context.Context) error { return s.disableTOTPLocked(ctx, p, confirmation, snapshot) },
	))
}

func (s *Service) activateLocked(
	ctx context.Context,
	p auth.Principal,
	dto ActivateDTO,
	snapshot credentialSnapshot,
	phc string,
) (view.AuthIssuedSessionView, error) {
	rows, err := s.lockRows(ctx, p, nil)
	if err != nil {
		return view.AuthIssuedSessionView{}, err
	}
	if !unchanged(rows, snapshot) {
		return view.AuthIssuedSessionView{}, auth.ErrUnauthorized
	}
	if rows.session.State != auth.SessionStateActivationRequired {
		return view.AuthIssuedSessionView{}, auth.ErrStateConflict
	}
	active, err := s.activationFactor(ctx, rows, dto)
	if err != nil {
		return view.AuthIssuedSessionView{}, err
	}
	err = rows.user.Activate(phc, dto.Login, s.now())
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("Activate", err)
	}
	err = s.users.UpdateUser(ctx, rows.user)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("UpdateUser", err)
	}
	err = s.sessions.DeleteUserSessions(ctx, rows.user.ID)
	if err != nil {
		return view.AuthIssuedSessionView{}, operationError("DeleteUserSessions", err)
	}
	if active != nil {
		err = s.totp.PutActiveTOTP(ctx, *active)
		if err != nil {
			return view.AuthIssuedSessionView{}, operationError("PutActiveTOTP", err)
		}
	}
	rows.active = active
	result, err := s.issue(ctx, rows, auth.SessionStateAuthenticated, s.now())

	return result, err
}

func (s *Service) confirmSetupLocked(
	ctx context.Context,
	p auth.Principal,
	dto ConfirmSetupDTO,
	snapshot credentialSnapshot,
) (*view.AuthIssuedSessionView, error) {
	var result *view.AuthIssuedSessionView

	rows, err := s.lockRows(ctx, p, nil)
	if err != nil {
		return nil, err
	}
	if !unchanged(rows, snapshot) {
		return nil, auth.ErrUnauthorized
	}
	draft, err := s.confirmDraft(ctx, rows, dto)
	if err != nil {
		return nil, err
	}
	draft.Activate()
	err = s.totp.PutActiveTOTP(ctx, draft)
	if err != nil {
		return nil, operationError("PutActiveTOTP", err)
	}
	err = s.sessions.DeleteUserSessions(ctx, rows.user.ID)
	if err != nil {
		return nil, operationError("DeleteUserSessions", err)
	}
	if rows.session.State == auth.SessionStateTOTPSetupRequired {
		rows.active = &draft
		issued, issueErr := s.issue(ctx, rows, auth.SessionStateAuthenticated, s.now())
		if issueErr != nil {
			return nil, issueErr
		}
		result = &issued
	}

	return result, nil
}

func (s *Service) createSetupLocked(ctx context.Context, p auth.Principal) (view.AuthTOTPSetupView, error) {
	rows, err := s.lockRows(ctx, p, nil)
	if err != nil {
		return view.AuthTOTPSetupView{}, err
	}
	if rows.settings.Policy == auth.PolicyDisabled {
		return view.AuthTOTPSetupView{}, auth.ErrPolicyInvalid
	}
	if rows.session.State == auth.SessionStateTOTPRequired {
		return view.AuthTOTPSetupView{}, auth.ErrStateConflict
	}
	seed, err := s.codes.GenerateSecret()
	if err != nil {
		return view.AuthTOTPSetupView{}, operationError("GenerateSecret", err)
	}
	buffer := secret.WrapBuf(seed)
	defer buffer.Zero()
	id := ids.NewGenerationID()
	ciphertext, err := s.protector.SealTOTP(
		ctx,
		auth.TOTPBinding{SignerID: s.signerID, UserID: rows.user.ID, GenerationID: id},
		buffer.Bytes(),
	)
	if err != nil {
		return view.AuthTOTPSetupView{}, operationError("SealTOTP", err)
	}
	uri, err := s.codes.EnrollmentURI(buffer.Bytes(), s.signerID, rows.user.Login)
	if err != nil {
		return view.AuthTOTPSetupView{}, operationError("EnrollmentURI", err)
	}
	expiry := minTime(s.now().Add(s.config.TOTPDraftTTL), rows.session.ExpiresAt)
	if rows.user.TemporaryExpiresAt.Valid {
		expiry = minTime(expiry, rows.user.TemporaryExpiresAt.Val)
	}
	err = s.totp.ReplaceDraft(
		ctx,
		auth.TOTP{
			GenerationID:     id,
			UserID:           rows.user.ID,
			SessionID:        rows.session.ID,
			Ciphertext:       ciphertext,
			ExpiresAt:        null.From(expiry),
			LastAcceptedStep: null.Null[int64]{},
		},
	)
	if err != nil {
		return view.AuthTOTPSetupView{}, operationError("ReplaceDraft", err)
	}
	result := view.AuthTOTPSetupView{SetupID: id.UUID(), URI: uri, ExpiresAt: expiry}

	return result, nil
}

func (s *Service) changePasswordLocked(
	ctx context.Context,
	p auth.Principal,
	dto ChangePasswordDTO,
	snapshot credentialSnapshot,
	phc string,
) error {
	rows, err := s.lockRows(ctx, p, nil)
	if err != nil {
		return err
	}
	if !unchanged(rows, snapshot) {
		return auth.ErrUnauthorized
	}
	if rows.session.State != auth.SessionStateAuthenticated {
		return auth.ErrForbidden
	}
	err = s.consumeConfirmation(ctx, rows, dto.Confirmation)
	if err != nil {
		return err
	}
	rows.user.ChangePassword(phc, s.now())
	err = s.users.UpdateUser(ctx, rows.user)
	if err != nil {
		return operationError("UpdateUser", err)
	}

	return operationError("DeleteUserSessions", s.sessions.DeleteUserSessions(ctx, rows.user.ID))
}

func (s *Service) disableTOTPLocked(
	ctx context.Context,
	p auth.Principal,
	confirmation auth.Confirmation,
	snapshot credentialSnapshot,
) error {
	rows, err := s.lockRows(ctx, p, nil)
	if err != nil {
		return err
	}
	if !unchanged(rows, snapshot) {
		return auth.ErrUnauthorized
	}
	if rows.session.State != auth.SessionStateAuthenticated {
		return auth.ErrForbidden
	}
	if rows.settings.Policy == auth.PolicyRequired {
		return auth.ErrPolicyInvalid
	}
	if rows.active == nil {
		return auth.ErrStateConflict
	}
	err = s.consumeConfirmation(ctx, rows, confirmation)
	if err != nil {
		return err
	}
	err = s.totp.DeleteUserTOTP(ctx, rows.user.ID)
	if err != nil {
		return operationError("DeleteUserTOTP", err)
	}

	return operationError("DeleteUserSessions", s.sessions.DeleteUserSessions(ctx, rows.user.ID))
}

func (s *Service) activationFactor(ctx context.Context, rows currentRows, dto ActivateDTO) (*auth.TOTP, error) {
	if dto.Login.Valid && rows.user.Role != auth.RoleOwner {
		return nil, auth.ErrForbidden
	}
	if rows.settings.Policy == auth.PolicyRequired && dto.TOTP == nil ||
		rows.settings.Policy == auth.PolicyDisabled && dto.TOTP != nil {
		return nil, auth.ErrPolicyInvalid
	}
	var active *auth.TOTP
	if dto.TOTP != nil {
		draft, draftErr := s.draft(ctx, rows, *dto.TOTP)
		if draftErr != nil {
			return nil, draftErr
		}
		draft.Activate()
		active = &draft
	}

	return active, nil
}

func (s *Service) confirmDraft(ctx context.Context, rows currentRows, dto ConfirmSetupDTO) (auth.TOTP, error) {
	if rows.settings.Policy == auth.PolicyDisabled {
		return auth.TOTP{}, auth.ErrPolicyInvalid
	}
	if rows.session.State != auth.SessionStateAuthenticated &&
		rows.session.State != auth.SessionStateTOTPSetupRequired {
		return auth.TOTP{}, auth.ErrStateConflict
	}
	draft, err := s.draft(ctx, rows, dto.SetupProof)
	if err != nil {
		return auth.TOTP{}, err
	}
	if rows.session.State == auth.SessionStateAuthenticated {
		if dto.Confirmation == nil {
			return auth.TOTP{}, auth.ErrUnauthorized
		}
		err = s.consumeConfirmation(ctx, rows, *dto.Confirmation)
		if err != nil {
			return auth.TOTP{}, err
		}
	}

	return draft, nil
}
