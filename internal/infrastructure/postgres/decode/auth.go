package decode

import (
	"time"

	"github.com/gokern/null"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// AuthUser maps an auth_users row. The password hash of a deleted user is NULL
// and reads as the empty string, which the domain's own states account for.
func (*Decoder) AuthUser(row sqlc.AuthUser) auth.User {
	return auth.User{
		HasTOTP:            false,
		ID:                 ids.UserID(row.UserID),
		Login:              row.Login,
		Role:               auth.Role(row.Role),
		State:              auth.UserState(row.State),
		PasswordPHC:        row.PasswordPhc.String,
		TemporaryExpiresAt: authTimestamp(row.TemporaryExpiresAt),
		CredentialsVersion: row.CredentialsVersion,
		CreatedAt:          row.CreatedAt.Time.UTC(),
		UpdatedAt:          row.UpdatedAt.Time.UTC(),
	}
}

// AuthSession maps an auth_sessions row.
func (*Decoder) AuthSession(row sqlc.AuthSession) *auth.Session {
	var verifier [32]byte
	copy(verifier[:], row.TokenVerifier)

	return &auth.Session{
		ID:                 ids.SessionID(row.SessionID),
		UserID:             ids.UserID(row.UserID),
		TokenVerifier:      verifier,
		State:              auth.SessionState(row.Flow),
		CredentialsVersion: row.CredentialsVersion,
		CreatedAt:          row.CreatedAt.Time.UTC(),
		ExpiresAt:          row.ExpiresAt.Time.UTC(),
		IdleExpiresAt:      row.IdleExpiresAt.Time.UTC(),
	}
}

// AuthTOTP maps an auth_totp row, an active factor or a draft.
func (*Decoder) AuthTOTP(row sqlc.AuthTotp) *auth.TOTP {
	var step null.Null[int64]
	if row.LastAcceptedStep.Valid {
		step = null.From(row.LastAcceptedStep.Int64)
	}

	return &auth.TOTP{
		GenerationID:     ids.GenerationID(row.GenerationID),
		UserID:           ids.UserID(row.UserID),
		SessionID:        ids.SessionID(row.SessionID.Bytes),
		Ciphertext:       row.Ciphertext,
		ExpiresAt:        authTimestamp(row.ExpiresAt),
		LastAcceptedStep: step,
	}
}

// AuthSettings maps the auth_settings singleton.
func (*Decoder) AuthSettings(row sqlc.AuthSetting) auth.Settings {
	return auth.Settings{
		Policy:              auth.Policy(row.TotpPolicy),
		PolicyVersion:       row.PolicyVersion,
		InitializationState: auth.InitializationState(row.InitializationState),
		InitialOwnerID:      ids.UserID(row.InitialOwnerID.Bytes),
		ProvisionedAt:       authTimestamp(row.ProvisionedAt),
	}
}

func authTimestamp(value pgtype.Timestamptz) null.Null[time.Time] {
	if !value.Valid {
		return null.Null[time.Time]{}
	}

	return null.From(value.Time.UTC())
}
