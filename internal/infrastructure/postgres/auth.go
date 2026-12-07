package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

const authCleanupBatchSize int32 = 100

type AuthRepo struct {
	database *Database
	sql      *sqlc.Queries
}

var _ auth.Repository = (*AuthRepo)(nil)

func NewAuthRepo(database *Database) *AuthRepo { return &AuthRepo{database: database, sql: sqlc.New()} }
func authTime(t null.Null[time.Time]) pgtype.Timestamptz {
	if !t.Valid {
		return pgtype.Timestamptz{}
	}

	return encodeTimestamp(t.Val)
}
func authTimeNull(t pgtype.Timestamptz) null.Null[time.Time] {
	if !t.Valid {
		return null.Null[time.Time]{}
	}

	return null.From(t.Time.UTC())
}
func authUUID(id uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: id, Valid: id != uuid.Nil} }
func authResult(rowsAffected int64, err error) error {
	if err != nil {
		return authWriteError(err)
	}
	if rowsAffected == 0 {
		return auth.ErrStateConflict
	}

	return nil
}
func authWriteError(err error) error {
	if constraintError, ok := errors.AsType[*pgconn.PgError](err); ok {
		if constraintError.Code == "23505" && constraintError.ConstraintName == "auth_users_login" {
			return auth.ErrLoginConflict
		}
	}
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "writing local auth")
	}

	return nil
}
func authUser(row sqlc.AuthUser) auth.User {
	return auth.User{
		HasTOTP:            false,
		ID:                 ids.UserID(row.UserID),
		Login:              row.Login,
		Role:               auth.Role(row.Role),
		State:              auth.UserState(row.State),
		PasswordPHC:        row.PasswordPhc.String,
		TemporaryExpiresAt: authTimeNull(row.TemporaryExpiresAt),
		CredentialsVersion: row.CredentialsVersion,
		CreatedAt:          row.CreatedAt.Time.UTC(),
		UpdatedAt:          row.UpdatedAt.Time.UTC(),
	}
}
func authSession(row sqlc.AuthSession, err error) (*auth.Session, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Optional auth state is represented by absence.
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth session")
	}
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
	}, nil
}
func authTOTP(row sqlc.AuthTotp, err error) (*auth.TOTP, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Optional auth state is represented by absence.
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth TOTP")
	}
	var step null.Null[int64]
	if row.LastAcceptedStep.Valid {
		step = null.From(row.LastAcceptedStep.Int64)
	}

	return &auth.TOTP{
		GenerationID:     ids.GenerationID(row.GenerationID),
		UserID:           ids.UserID(row.UserID),
		SessionID:        ids.SessionID(row.SessionID.Bytes),
		Ciphertext:       row.Ciphertext,
		ExpiresAt:        authTimeNull(row.ExpiresAt),
		LastAcceptedStep: step,
	}, nil
}
func authSettings(row sqlc.AuthSetting, err error) (auth.Settings, error) {
	if err != nil {
		return auth.Settings{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth settings singleton")
	}

	return auth.Settings{
		Policy:              auth.Policy(row.TotpPolicy),
		PolicyVersion:       row.PolicyVersion,
		InitializationState: auth.InitializationState(row.InitializationState),
		InitialOwnerID:      ids.UserID(row.InitialOwnerID.Bytes),
		ProvisionedAt:       authTimeNull(row.ProvisionedAt),
	}, nil
}
func (r *AuthRepo) GetSettings(ctx context.Context) (auth.Settings, error) {
	row, err := r.sql.AuthSettings(ctx, r.database.client(ctx))

	return authSettings(row, err)
}

//nolint:revive // The domain port explicitly selects shared or exclusive singleton locking.
func (r *AuthRepo) LockSettings(ctx context.Context, exclusive bool) (auth.Settings, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return auth.Settings{}, err
	}
	if exclusive {
		row, queryErr := r.sql.AuthSettingsLock(ctx, client)

		return authSettings(row, queryErr)
	}
	row, queryErr := r.sql.AuthSettingsShare(ctx, client)

	return authSettings(row, queryErr)
}
func (r *AuthRepo) GetUser(ctx context.Context, id auth.UserID) (*auth.User, error) {
	row, err := r.sql.AuthUser(ctx, r.database.client(ctx), id.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Optional auth state is represented by absence.
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth user")
	}
	u := authUser(row.AuthUser)
	u.HasTOTP = row.HasTotp

	return &u, nil
}
func (r *AuthRepo) GetUserByLogin(ctx context.Context, id string) (*auth.User, error) {
	row, err := r.sql.AuthUserLogin(ctx, r.database.client(ctx), id)
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Optional auth state is represented by absence.
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth user")
	}
	u := authUser(row)

	return &u, nil
}
func (r *AuthRepo) LockUsers(ctx context.Context, users []auth.UserID) ([]auth.User, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	values := make([]string, len(users))
	for i, id := range users {
		values[i] = id.String()
	}
	rows, err := r.sql.AuthLockUsers(ctx, client, values)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking auth users")
	}
	result := make([]auth.User, 0, len(rows))
	for _, row := range rows {
		result = append(result, authUser(row))
	}

	return result, nil
}
func (r *AuthRepo) GetSessionByVerifier(ctx context.Context, v [32]byte) (*auth.Session, error) {
	row, err := r.sql.AuthSession(ctx, r.database.client(ctx), v[:])

	return authSession(row, err)
}
func (r *AuthRepo) LockSession(ctx context.Context, id auth.SessionID) (*auth.Session, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.AuthLockSession(ctx, client, id.UUID())

	return authSession(row, err)
}
func (r *AuthRepo) GetActiveTOTP(ctx context.Context, id auth.UserID) (*auth.TOTP, error) {
	row, err := r.sql.AuthActiveTOTP(ctx, r.database.client(ctx), id.UUID())

	return authTOTP(row, err)
}
func (r *AuthRepo) GetDraft(ctx context.Context, id auth.SessionID, generation auth.GenerationID) (*auth.TOTP, error) {
	row, err := r.sql.AuthDraft(
		ctx,
		r.database.client(ctx),
		sqlc.AuthDraftParams{SessionID: authUUID(id.UUID()), GenerationID: generation.UUID()},
	)

	return authTOTP(row, err)
}
func (r *AuthRepo) InsertUser(ctx context.Context, user auth.User) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	return authWriteError(
		r.sql.AuthInsertUser(
			ctx,
			client,
			sqlc.AuthInsertUserParams{
				UserID:             user.ID.UUID(),
				Login:              user.Login,
				Role:               string(user.Role),
				State:              string(user.State),
				PasswordPhc:        pgtype.Text{String: user.PasswordPHC, Valid: user.State != auth.UserStateDeleted},
				TemporaryExpiresAt: authTime(user.TemporaryExpiresAt),
				CredentialsVersion: user.CredentialsVersion,
				CreatedAt:          encodeTimestamp(user.CreatedAt),
				UpdatedAt:          encodeTimestamp(user.UpdatedAt),
			},
		),
	)
}
func (r *AuthRepo) UpdateUser(ctx context.Context, user auth.User) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}
	rowsAffected, queryErr := r.sql.AuthUpdateUser(
		ctx,
		client,
		sqlc.AuthUpdateUserParams{
			UserID:             user.ID.UUID(),
			Login:              user.Login,
			Role:               string(user.Role),
			State:              string(user.State),
			PasswordPhc:        pgtype.Text{String: user.PasswordPHC, Valid: user.State != auth.UserStateDeleted},
			TemporaryExpiresAt: authTime(user.TemporaryExpiresAt),
			CredentialsVersion: user.CredentialsVersion,
			UpdatedAt:          encodeTimestamp(user.UpdatedAt),
		},
	)

	return authResult(rowsAffected, queryErr)
}
func (r *AuthRepo) InsertSession(ctx context.Context, v auth.Session) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	return authWriteError(
		r.sql.AuthInsertSession(
			ctx,
			client,
			sqlc.AuthInsertSessionParams{
				SessionID:          v.ID.UUID(),
				UserID:             v.UserID.UUID(),
				TokenVerifier:      v.TokenVerifier[:],
				Flow:               string(v.State),
				CredentialsVersion: v.CredentialsVersion,
				CreatedAt:          encodeTimestamp(v.CreatedAt),
				ExpiresAt:          encodeTimestamp(v.ExpiresAt),
				IdleExpiresAt:      encodeTimestamp(v.IdleExpiresAt),
			},
		),
	)
}

func (r *AuthRepo) TouchSession(
	ctx context.Context,
	id auth.SessionID,
	version int64,
	now time.Time,
	idle time.Time,
) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}
	rowsAffected, queryErr := r.sql.AuthUpdateSession(
		ctx,
		client,
		sqlc.AuthUpdateSessionParams{
			SessionID:          id.UUID(),
			CredentialsVersion: version,
			Now:                encodeTimestamp(now),
			IdleExpiresAt:      encodeTimestamp(idle),
		},
	)

	return authResult(rowsAffected, queryErr)
}
func (r *AuthRepo) DeleteSession(ctx context.Context, id auth.SessionID) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	return authWriteError(r.sql.AuthDeleteSession(ctx, client, id.UUID()))
}
func (r *AuthRepo) DeleteUserSessions(ctx context.Context, id auth.UserID) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	return authWriteError(r.sql.AuthDeleteUserSessions(ctx, client, id.UUID()))
}
func (r *AuthRepo) DeleteUserTOTP(ctx context.Context, id auth.UserID) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	return authWriteError(r.sql.AuthDeleteUserTOTP(ctx, client, id.UUID()))
}
func (r *AuthRepo) DeleteAllSessions(ctx context.Context) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	return authWriteError(r.sql.AuthDeleteAllSessions(ctx, client))
}
func (r *AuthRepo) DeleteAllTOTP(ctx context.Context) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	return authWriteError(r.sql.AuthDeleteAllTOTP(ctx, client))
}
func (r *AuthRepo) ReplaceDraft(ctx context.Context, v auth.TOTP) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}
	if v.SessionID.IsZero() {
		return auth.ErrInvalidInput
	}
	queryErr := r.sql.AuthDeleteDraft(ctx, client, authUUID(v.SessionID.UUID()))
	if queryErr != nil {
		return authWriteError(queryErr)
	}
	step := pgtype.Int8{Int64: 0, Valid: false}
	if v.LastAcceptedStep.Valid {
		step = pgtype.Int8{Int64: v.LastAcceptedStep.Val, Valid: true}
	}

	return authWriteError(
		r.sql.AuthInsertTOTP(
			ctx,
			client,
			sqlc.AuthInsertTOTPParams{
				GenerationID:     v.GenerationID.UUID(),
				UserID:           v.UserID.UUID(),
				SessionID:        authUUID(v.SessionID.UUID()),
				Kind:             "draft",
				Ciphertext:       v.Ciphertext,
				ExpiresAt:        authTime(v.ExpiresAt),
				LastAcceptedStep: step,
			},
		),
	)
}
func (r *AuthRepo) PutActiveTOTP(ctx context.Context, v auth.TOTP) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}
	if !v.SessionID.IsZero() {
		return auth.ErrInvalidInput
	}
	queryErr := r.sql.AuthDeleteActiveTOTP(ctx, client, v.UserID.UUID())
	if queryErr != nil {
		return authWriteError(queryErr)
	}
	step := pgtype.Int8{Int64: 0, Valid: false}
	if v.LastAcceptedStep.Valid {
		step = pgtype.Int8{Int64: v.LastAcceptedStep.Val, Valid: true}
	}
	rowsAffected, promotionErr := r.sql.AuthPromoteDraft(
		ctx,
		client,
		sqlc.AuthPromoteDraftParams{
			GenerationID:     v.GenerationID.UUID(),
			UserID:           v.UserID.UUID(),
			LastAcceptedStep: step,
		},
	)
	if promotionErr != nil {
		return authWriteError(promotionErr)
	}
	if rowsAffected > 0 {
		return nil
	}

	return authWriteError(
		r.sql.AuthInsertTOTP(
			ctx,
			client,
			sqlc.AuthInsertTOTPParams{
				GenerationID:     v.GenerationID.UUID(),
				UserID:           v.UserID.UUID(),
				SessionID:        authUUID(v.SessionID.UUID()),
				Kind:             "active",
				Ciphertext:       v.Ciphertext,
				ExpiresAt:        authTime(v.ExpiresAt),
				LastAcceptedStep: step,
			},
		),
	)
}
func (r *AuthRepo) AdvanceTOTPStep(ctx context.Context, id auth.GenerationID, step int64) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}
	rowsAffected, queryErr := r.sql.AuthAdvanceTOTPStep(
		ctx,
		client,
		sqlc.AuthAdvanceTOTPStepParams{
			GenerationID:     id.UUID(),
			LastAcceptedStep: pgtype.Int8{Int64: step, Valid: true},
		},
	)

	return authResult(rowsAffected, queryErr)
}
func (r *AuthRepo) UpdateSettings(ctx context.Context, v auth.Settings) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}
	rowsAffected, queryErr := r.sql.AuthUpdateSettings(
		ctx,
		client,
		sqlc.AuthUpdateSettingsParams{
			TotpPolicy:          string(v.Policy),
			PolicyVersion:       v.PolicyVersion,
			InitializationState: string(v.InitializationState),
			InitialOwnerID:      authUUID(v.InitialOwnerID.UUID()),
			ProvisionedAt:       authTime(v.ProvisionedAt),
		},
	)

	return authResult(rowsAffected, queryErr)
}
func (r *AuthRepo) CleanupExpired(ctx context.Context, now time.Time, limit int32) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}
	if limit <= 0 {
		return nil
	}
	batchLimit := min(limit, authCleanupBatchSize)
	// Cleanup runs with the caller's user/session locks already held. Unlike
	// ordinary auth writers, it may acquire further users out of order only
	// because every maintenance user acquisition skips contention without waiting.
	users, queryErr := r.sql.AuthCleanupUsers(
		ctx,
		client,
		sqlc.AuthCleanupUsersParams{ExpiresAt: encodeTimestamp(now), Limit: batchLimit},
	)
	if queryErr != nil {
		return authWriteError(queryErr)
	}
	if len(users) == 0 {
		return nil
	}
	userIDs := make([]string, len(users))
	for i, user := range users {
		userIDs[i] = user.String()
	}
	rowsAffected, queryErr := r.sql.AuthCleanupSessions(
		ctx,
		client,
		sqlc.AuthCleanupSessionsParams{UserIds: userIDs, ExpiresAt: encodeTimestamp(now), BatchLimit: batchLimit},
	)
	if queryErr != nil {
		return authWriteError(queryErr)
	}

	return authWriteError(
		r.sql.AuthCleanupDrafts(
			ctx,
			client,
			sqlc.AuthCleanupDraftsParams{
				UserIds:    userIDs,
				ExpiresAt:  encodeTimestamp(now),
				BatchLimit: batchLimit - int32(rowsAffected),
			},
		),
	)
}
func (r *AuthRepo) CountUsers(ctx context.Context) (int64, error) {
	rowsAffected, queryErr := r.sql.AuthCountUsers(ctx, r.database.client(ctx))
	if queryErr != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, queryErr), "counting auth users")
	}

	return rowsAffected, nil
}
func (r *AuthRepo) ListUsers(ctx context.Context, pager paging.Pager[auth.UserOrderBy]) ([]auth.User, error) {
	p := pager.ToPagerSQL()
	if p.Field() != string(auth.UserOrderByCreatedAt) && p.Field() != string(auth.UserOrderByLogin) {
		return nil, auth.ErrInvalidInput
	}
	rows, queryErr := r.sql.AuthListUsers(
		ctx,
		r.database.client(ctx),
		sqlc.AuthListUsersParams{
			Sort:       p.Field(),
			Descending: p.Desc(),
			PageLimit:  postgresInt64(p.Limit()),
			PageOffset: postgresInt64(p.Offset()),
		},
	)
	if queryErr != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, queryErr), "listing auth users")
	}
	result := make([]auth.User, 0, len(rows))
	for _, row := range rows {
		user := authUser(row.AuthUser)
		user.HasTOTP = row.HasTotp
		result = append(result, user)
	}

	return result, nil
}
