package encode

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// The two kinds of TOTP row the auth_totp table holds.
const (
	totpDraft  = "draft"
	totpActive = "active"
)

// authPassword is the password hash column: NULL for a deleted user, whatever
// the in-memory value says.
func authPassword(user auth.User) pgtype.Text {
	return pgtype.Text{String: user.PasswordPHC, Valid: user.State != auth.UserStateDeleted}
}

// AuthUserInsert encodes a user for its INSERT.
func (*Encoder) AuthUserInsert(user auth.User) sqlc.AuthInsertUserParams {
	return sqlc.AuthInsertUserParams{
		UserID:             user.ID.UUID(),
		Login:              user.Login,
		Role:               string(user.Role),
		State:              string(user.State),
		PasswordPhc:        authPassword(user),
		TemporaryExpiresAt: pgconv.TimestamptzNullable(user.TemporaryExpiresAt),
		CredentialsVersion: user.CredentialsVersion,
		CreatedAt:          pgconv.Timestamptz(user.CreatedAt),
		UpdatedAt:          pgconv.Timestamptz(user.UpdatedAt),
	}
}

// AuthUserUpdate encodes a user for its UPDATE.
func (*Encoder) AuthUserUpdate(user auth.User) sqlc.AuthUpdateUserParams {
	return sqlc.AuthUpdateUserParams{
		UserID:             user.ID.UUID(),
		Login:              user.Login,
		Role:               string(user.Role),
		State:              string(user.State),
		PasswordPhc:        authPassword(user),
		TemporaryExpiresAt: pgconv.TimestamptzNullable(user.TemporaryExpiresAt),
		CredentialsVersion: user.CredentialsVersion,
		UpdatedAt:          pgconv.Timestamptz(user.UpdatedAt),
	}
}

// AuthSessionInsert encodes a session for its INSERT.
func (*Encoder) AuthSessionInsert(value auth.Session) sqlc.AuthInsertSessionParams {
	return sqlc.AuthInsertSessionParams{
		SessionID:          value.ID.UUID(),
		UserID:             value.UserID.UUID(),
		TokenVerifier:      value.TokenVerifier[:],
		Flow:               string(value.State),
		CredentialsVersion: value.CredentialsVersion,
		CreatedAt:          pgconv.Timestamptz(value.CreatedAt),
		ExpiresAt:          pgconv.Timestamptz(value.ExpiresAt),
		IdleExpiresAt:      pgconv.Timestamptz(value.IdleExpiresAt),
	}
}

// AuthSessionTouch encodes the idle-window move of a session.
func (*Encoder) AuthSessionTouch(
	id auth.SessionID, version int64, now, idle time.Time,
) sqlc.AuthUpdateSessionParams {
	return sqlc.AuthUpdateSessionParams{
		SessionID:          id.UUID(),
		CredentialsVersion: version,
		Now:                pgconv.Timestamptz(now),
		IdleExpiresAt:      pgconv.Timestamptz(idle),
	}
}

// AuthDraftKey encodes the session a draft factor belongs to. The zero session
// means no session: the key of a draft that was never bound to one is NULL and
// matches nothing.
func (*Encoder) AuthDraftKey(id auth.SessionID) pgtype.UUID {
	return pgconv.UUIDZeroIsNull(id.UUID())
}

// AuthDraftLookup encodes the key of one draft factor.
func (e *Encoder) AuthDraftLookup(id auth.SessionID, generation auth.GenerationID) sqlc.AuthDraftParams {
	return sqlc.AuthDraftParams{SessionID: e.AuthDraftKey(id), GenerationID: generation.UUID()}
}

// AuthDraftInsert encodes a draft factor for its INSERT.
func (e *Encoder) AuthDraftInsert(value auth.TOTP) sqlc.AuthInsertTOTPParams {
	return e.authTOTPInsert(value, totpDraft)
}

// AuthActiveInsert encodes an active factor for its INSERT.
func (e *Encoder) AuthActiveInsert(value auth.TOTP) sqlc.AuthInsertTOTPParams {
	return e.authTOTPInsert(value, totpActive)
}

func (e *Encoder) authTOTPInsert(value auth.TOTP, kind string) sqlc.AuthInsertTOTPParams {
	return sqlc.AuthInsertTOTPParams{
		GenerationID:     value.GenerationID.UUID(),
		UserID:           value.UserID.UUID(),
		SessionID:        e.AuthDraftKey(value.SessionID),
		Kind:             kind,
		Ciphertext:       value.Ciphertext,
		ExpiresAt:        pgconv.TimestamptzNullable(value.ExpiresAt),
		LastAcceptedStep: pgconv.Int8Nullable(value.LastAcceptedStep),
	}
}

// AuthPromote encodes the promotion of a draft factor to the active one.
func (*Encoder) AuthPromote(value auth.TOTP) sqlc.AuthPromoteDraftParams {
	return sqlc.AuthPromoteDraftParams{
		GenerationID:     value.GenerationID.UUID(),
		UserID:           value.UserID.UUID(),
		LastAcceptedStep: pgconv.Int8Nullable(value.LastAcceptedStep),
	}
}

// AuthTOTPStep encodes the advance of a factor's last accepted step.
func (*Encoder) AuthTOTPStep(id auth.GenerationID, step int64) sqlc.AuthAdvanceTOTPStepParams {
	return sqlc.AuthAdvanceTOTPStepParams{
		GenerationID:     id.UUID(),
		LastAcceptedStep: pgconv.Int8(step),
	}
}

// AuthSettingsUpdate encodes the auth_settings singleton for its UPDATE. The
// initial owner is absent until the settings are provisioned: the zero
// identifier is NULL.
func (*Encoder) AuthSettingsUpdate(value auth.Settings) sqlc.AuthUpdateSettingsParams {
	return sqlc.AuthUpdateSettingsParams{
		TotpPolicy:          string(value.Policy),
		PolicyVersion:       value.PolicyVersion,
		InitializationState: string(value.InitializationState),
		InitialOwnerID:      pgconv.UUIDZeroIsNull(value.InitialOwnerID.UUID()),
		ProvisionedAt:       pgconv.TimestamptzNullable(value.ProvisionedAt),
	}
}
