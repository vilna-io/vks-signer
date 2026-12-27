package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// AcceptanceRepo keeps the node's acceptance of each account at its mark,
// one row per account, with or without an account row, and the count of
// its acceptances of each account above key epoch 0. The mark only rises
// and a row never moves to another vault or is deleted; a count is never
// deleted either.
//
// GetLock, Raise and TakeCount run inside the caller's unit, after the
// caller locked the account's vault row (VaultRepo.GetLockByVaultID). Only
// the signer process holds grants on the tables.
type AcceptanceRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewAcceptanceRepo(handle Handle) *AcceptanceRepo {
	return &AcceptanceRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Get reads the acceptance of the account; false when the node accepted
// none.
func (r *AcceptanceRepo) Get(ctx context.Context, accountID ids.AccountID) (*account.Acceptance, bool, error) {
	row, found, err := lookup(r.sql.AccountAcceptanceFind(ctx, r.Client(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading an account acceptance")
	}

	if !found {
		return nil, false, nil
	}

	return r.decode(row)
}

// GetLock reads and locks the acceptance of the account; false when the
// node accepted none, in which case nothing is locked.
func (r *AcceptanceRepo) GetLock(ctx context.Context, accountID ids.AccountID) (*account.Acceptance, bool, error) {
	row, found, err := lookup(r.sql.AccountAcceptanceGetLock(ctx, r.TxClient(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking an account acceptance")
	}

	if !found {
		return nil, false, nil
	}

	return r.decode(row)
}

// Raise stores the acceptance as the account's mark and reports whether it
// did: false when the stored mark is at or above a.KeyEpoch, when the stored
// row names another vault, or when the vault is joining or not stored. Each
// leaves the stored row as it was.
func (r *AcceptanceRepo) Raise(ctx context.Context, a account.Acceptance) (bool, error) {
	params, err := r.encoder.AccountAcceptanceRaise(a)
	if err != nil {
		return false, werr.Wrapf(err, "encoding an account acceptance")
	}

	affected, err := r.sql.AccountAcceptanceRaise(ctx, r.TxClient(ctx), params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing an account acceptance")
	}

	return affected == 1, nil
}

// TakeCount counts one new acceptance of the account above key epoch 0 and
// reports whether it did: false when the count is at limit. A count whose
// end has passed by now counts as absent and starts again at one with
// expiresAt; a count that does not exist starts at one with expiresAt; a
// count that goes on keeps its end.
func (r *AcceptanceRepo) TakeCount(
	ctx context.Context, accountID ids.AccountID, limit int32, expiresAt, now time.Time,
) (bool, error) {
	_, err := r.sql.AccountAcceptanceCountTake(ctx, r.TxClient(ctx), sqlc.AccountAcceptanceCountTakeParams{
		AccountID: accountID.UUID(), ExpiresAt: pgconv.Timestamptz(expiresAt),
		Now: pgconv.Timestamptz(now), Cap: limit,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}

	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "taking an account acceptance count")
	}

	return true, nil
}

// Counted reads how many acceptances of the account the count holds at
// now: none when there is no count or its end has passed by now, as
// TakeCount treats it.
func (r *AcceptanceRepo) Counted(ctx context.Context, accountID ids.AccountID, now time.Time) (int32, error) {
	accepted, err := r.sql.AccountAcceptanceCountAccepted(ctx, r.Client(ctx), sqlc.AccountAcceptanceCountAcceptedParams{
		AccountID: accountID.UUID(), Now: pgconv.Timestamptz(now),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading an account acceptance count")
	}

	return accepted, nil
}

func (r *AcceptanceRepo) decode(row sqlc.AccountAcceptance) (*account.Acceptance, bool, error) {
	acceptance, err := r.decoder.AccountAcceptance(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding an account acceptance")
	}

	return acceptance, true, nil
}
