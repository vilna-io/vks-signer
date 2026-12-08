package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

const authCleanupBatchSize int32 = 100

// AuthRepo persists local access: users, sessions, TOTP factors and the
// settings singleton.
type AuthRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewAuthRepo(handle Handle) *AuthRepo {
	return &AuthRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// authResult answers a write that has to move exactly the row it names: no
// matching row is a state conflict of the caller's view, not a storage fault.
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
	if constraintViolation(err, constraintAuthUsersLogin) {
		return auth.ErrLoginConflict
	}
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "writing local auth")
	}

	return nil
}

func (r *AuthRepo) GetSettings(ctx context.Context) (auth.Settings, error) {
	row, err := r.sql.AuthSettings(ctx, r.Client(ctx))

	return r.authSettings(row, err)
}

//nolint:revive // The domain port explicitly selects shared or exclusive singleton locking.
func (r *AuthRepo) LockSettings(ctx context.Context, exclusive bool) (auth.Settings, error) {
	client := r.TxClient(ctx)
	if exclusive {
		row, queryErr := r.sql.AuthSettingsLock(ctx, client)

		return r.authSettings(row, queryErr)
	}
	row, queryErr := r.sql.AuthSettingsShare(ctx, client)

	return r.authSettings(row, queryErr)
}

func (r *AuthRepo) GetUser(ctx context.Context, id auth.UserID) (*auth.User, bool, error) {
	row, found, err := lookup(r.sql.AuthUser(ctx, r.Client(ctx), id.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth user")
	}
	if !found {
		return nil, false, nil
	}
	user := r.decoder.AuthUser(row.AuthUser)
	user.HasTOTP = row.HasTotp

	return &user, true, nil
}

func (r *AuthRepo) GetUserByLogin(ctx context.Context, id string) (*auth.User, bool, error) {
	row, found, err := lookup(r.sql.AuthUserLogin(ctx, r.Client(ctx), id))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth user")
	}
	if !found {
		return nil, false, nil
	}
	user := r.decoder.AuthUser(row)

	return &user, true, nil
}

func (r *AuthRepo) LockUsers(ctx context.Context, users []auth.UserID) ([]auth.User, error) {
	client := r.TxClient(ctx)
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
		result = append(result, r.decoder.AuthUser(row))
	}

	return result, nil
}

func (r *AuthRepo) GetSessionByVerifier(ctx context.Context, v [32]byte) (*auth.Session, bool, error) {
	row, err := r.sql.AuthSession(ctx, r.Client(ctx), v[:])

	return r.session(row, err)
}

func (r *AuthRepo) LockSession(ctx context.Context, id auth.SessionID) (*auth.Session, bool, error) {
	client := r.TxClient(ctx)
	row, err := r.sql.AuthLockSession(ctx, client, id.UUID())

	return r.session(row, err)
}

func (r *AuthRepo) GetActiveTOTP(ctx context.Context, id auth.UserID) (*auth.TOTP, bool, error) {
	row, err := r.sql.AuthActiveTOTP(ctx, r.Client(ctx), id.UUID())

	return r.totp(row, err)
}

func (r *AuthRepo) GetDraft(
	ctx context.Context,
	id auth.SessionID,
	generation auth.GenerationID,
) (*auth.TOTP, bool, error) {
	row, err := r.sql.AuthDraft(ctx, r.Client(ctx), r.encoder.AuthDraftLookup(id, generation))

	return r.totp(row, err)
}

func (r *AuthRepo) InsertUser(ctx context.Context, user auth.User) error {
	client := r.TxClient(ctx)

	return authWriteError(r.sql.AuthInsertUser(ctx, client, r.encoder.AuthUserInsert(user)))
}

func (r *AuthRepo) UpdateUser(ctx context.Context, user auth.User) error {
	client := r.TxClient(ctx)
	rowsAffected, queryErr := r.sql.AuthUpdateUser(ctx, client, r.encoder.AuthUserUpdate(user))

	return authResult(rowsAffected, queryErr)
}

func (r *AuthRepo) InsertSession(ctx context.Context, v auth.Session) error {
	client := r.TxClient(ctx)

	return authWriteError(r.sql.AuthInsertSession(ctx, client, r.encoder.AuthSessionInsert(v)))
}

func (r *AuthRepo) TouchSession(
	ctx context.Context,
	id auth.SessionID,
	version int64,
	now time.Time,
	idle time.Time,
) error {
	client := r.TxClient(ctx)
	rowsAffected, queryErr := r.sql.AuthUpdateSession(ctx, client, r.encoder.AuthSessionTouch(id, version, now, idle))

	return authResult(rowsAffected, queryErr)
}

func (r *AuthRepo) DeleteSession(ctx context.Context, id auth.SessionID) error {
	client := r.TxClient(ctx)

	return authWriteError(r.sql.AuthDeleteSession(ctx, client, id.UUID()))
}

func (r *AuthRepo) DeleteUserSessions(ctx context.Context, id auth.UserID) error {
	client := r.TxClient(ctx)

	return authWriteError(r.sql.AuthDeleteUserSessions(ctx, client, id.UUID()))
}

func (r *AuthRepo) DeleteUserTOTP(ctx context.Context, id auth.UserID) error {
	client := r.TxClient(ctx)

	return authWriteError(r.sql.AuthDeleteUserTOTP(ctx, client, id.UUID()))
}

func (r *AuthRepo) DeleteAllSessions(ctx context.Context) error {
	client := r.TxClient(ctx)

	return authWriteError(r.sql.AuthDeleteAllSessions(ctx, client))
}

func (r *AuthRepo) DeleteAllTOTP(ctx context.Context) error {
	client := r.TxClient(ctx)

	return authWriteError(r.sql.AuthDeleteAllTOTP(ctx, client))
}

func (r *AuthRepo) ReplaceDraft(ctx context.Context, v auth.TOTP) error {
	client := r.TxClient(ctx)
	if v.SessionID.IsZero() {
		return auth.ErrInvalidInput
	}
	queryErr := r.sql.AuthDeleteDraft(ctx, client, r.encoder.AuthDraftKey(v.SessionID))
	if queryErr != nil {
		return authWriteError(queryErr)
	}

	return authWriteError(r.sql.AuthInsertTOTP(ctx, client, r.encoder.AuthDraftInsert(v)))
}

func (r *AuthRepo) PutActiveTOTP(ctx context.Context, v auth.TOTP) error {
	client := r.TxClient(ctx)
	if !v.SessionID.IsZero() {
		return auth.ErrInvalidInput
	}
	queryErr := r.sql.AuthDeleteActiveTOTP(ctx, client, v.UserID.UUID())
	if queryErr != nil {
		return authWriteError(queryErr)
	}
	rowsAffected, promotionErr := r.sql.AuthPromoteDraft(ctx, client, r.encoder.AuthPromote(v))
	if promotionErr != nil {
		return authWriteError(promotionErr)
	}
	if rowsAffected > 0 {
		return nil
	}

	return authWriteError(r.sql.AuthInsertTOTP(ctx, client, r.encoder.AuthActiveInsert(v)))
}

func (r *AuthRepo) AdvanceTOTPStep(ctx context.Context, id auth.GenerationID, step int64) error {
	client := r.TxClient(ctx)
	rowsAffected, queryErr := r.sql.AuthAdvanceTOTPStep(ctx, client, r.encoder.AuthTOTPStep(id, step))

	return authResult(rowsAffected, queryErr)
}

func (r *AuthRepo) UpdateSettings(ctx context.Context, v auth.Settings) error {
	client := r.TxClient(ctx)
	rowsAffected, queryErr := r.sql.AuthUpdateSettings(ctx, client, r.encoder.AuthSettingsUpdate(v))

	return authResult(rowsAffected, queryErr)
}

func (r *AuthRepo) CleanupExpired(ctx context.Context, now time.Time, limit int32) error {
	client := r.TxClient(ctx)
	if limit <= 0 {
		return nil
	}
	batchLimit := min(limit, authCleanupBatchSize)
	expiresAt := pgconv.Timestamptz(now)
	// Cleanup runs with the caller's user/session locks already held. Unlike
	// ordinary auth writers, it may acquire further users out of order only
	// because every maintenance user acquisition skips contention without waiting.
	users, queryErr := r.sql.AuthCleanupUsers(
		ctx,
		client,
		sqlc.AuthCleanupUsersParams{ExpiresAt: expiresAt, Limit: batchLimit},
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
		sqlc.AuthCleanupSessionsParams{UserIds: userIDs, ExpiresAt: expiresAt, BatchLimit: batchLimit},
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
				ExpiresAt:  expiresAt,
				BatchLimit: batchLimit - int32(rowsAffected),
			},
		),
	)
}

func (r *AuthRepo) CountUsers(ctx context.Context) (int64, error) {
	rowsAffected, queryErr := r.sql.AuthCountUsers(ctx, r.Client(ctx))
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
		r.Client(ctx),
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
		user := r.decoder.AuthUser(row.AuthUser)
		user.HasTOTP = row.HasTotp
		result = append(result, user)
	}

	return result, nil
}

// authSettings answers the singleton, whose absence is a failure of the
// installation and not a state: the migration inserts it.
func (r *AuthRepo) authSettings(row sqlc.AuthSetting, err error) (auth.Settings, error) {
	if err != nil {
		return auth.Settings{}, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth settings singleton")
	}

	return r.decoder.AuthSettings(row), nil
}

func (r *AuthRepo) session(stored sqlc.AuthSession, queryErr error) (*auth.Session, bool, error) {
	row, found, err := lookup(stored, queryErr)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth session")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.AuthSession(row), true, nil
}

func (r *AuthRepo) totp(stored sqlc.AuthTotp, queryErr error) (*auth.TOTP, bool, error) {
	row, found, err := lookup(stored, queryErr)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading auth TOTP")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.AuthTOTP(row), true, nil
}
