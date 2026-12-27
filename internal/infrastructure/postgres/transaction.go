package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type TransactionRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewTransactionRepo(handle Handle) *TransactionRepo {
	return &TransactionRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Insert stores an announced intent and reports whether it inserted a row.
// False means a row already holds the intent identifier.
func (r *TransactionRepo) Insert(ctx context.Context, value *transactiondomain.Transaction) (bool, error) {
	params, err := r.encoder.TransactionInsert(value)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding transaction intent")
	}

	_, err = r.sql.TransactionInsert(ctx, r.Client(ctx), params)

	created, err := inserted(err)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting transaction intent")
	}

	return created, nil
}

func (r *TransactionRepo) GetByIntentID(
	ctx context.Context,
	intentID ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	row, found, err := lookup(r.sql.TransactionFindByIntentID(ctx, r.Client(ctx), intentID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting transaction intent")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Transaction(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding transaction intent")
	}

	return stored, true, nil
}

func (r *TransactionRepo) GetLockByIntentID(
	ctx context.Context,
	intentID ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	client := r.TxClient(ctx)
	row, found, err := lookup(r.sql.TransactionGetLockByIntentID(ctx, client, intentID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking transaction intent")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Transaction(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding transaction intent")
	}

	return stored, true, nil
}

// GetBySigningAttempt reads, without a lock, the transaction that names
// the signing attempt; false when none does, which is also the answer for
// an attempt its transaction was repointed from.
func (r *TransactionRepo) GetBySigningAttempt(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*transactiondomain.Transaction, bool, error) {
	row, found, err := lookup(r.sql.TransactionFindBySigningAttempt(ctx, r.Client(ctx),
		pgconv.UUIDZeroIsNull(attemptID.UUID())))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"getting the transaction of a signing attempt")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Transaction(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding transaction intent")
	}

	return stored, true, nil
}

func (r *TransactionRepo) UpdateDecision(
	ctx context.Context,
	value *transactiondomain.Transaction,
) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.TransactionUpdateDecision(ctx, client, r.encoder.TransactionDecision(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating transaction decision")
	}

	return affected, nil
}

func (r *TransactionRepo) UpdateSigningAttempt(
	ctx context.Context,
	value *transactiondomain.Transaction,
	previous ids.AttemptID,
) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.TransactionUpdateSigningAttempt(
		ctx,
		client,
		r.encoder.TransactionSigningAttempt(value, previous),
	)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "adopting transaction signing attempt")
	}

	return affected, nil
}

func (r *TransactionRepo) UpdateResult(
	ctx context.Context,
	value *transactiondomain.Transaction,
	attempt ids.AttemptID,
) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.TransactionUpdateResult(ctx, client, r.encoder.TransactionResult(value, attempt))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing exact transaction result")
	}

	return affected, nil
}

func (r *TransactionRepo) UpdateParticipation(
	ctx context.Context,
	value *transactiondomain.Transaction,
	attemptID ids.AttemptID,
) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.TransactionUpdateParticipation(
		ctx,
		client,
		r.encoder.TransactionParticipation(value, attemptID),
	)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing signing participation")
	}

	return affected, nil
}

// UpdateFailure writes one transaction's failed state and code from the
// state its caller read under the row's lock, and reports the rows it
// matched: 0 when the row is in another state.
func (r *TransactionRepo) UpdateFailure(
	ctx context.Context,
	value *transactiondomain.Transaction,
	expected transactiondomain.State,
) (int64, error) {
	affected, err := r.sql.TransactionUpdateFailure(ctx, r.TxClient(ctx), sqlc.TransactionUpdateFailureParams{
		State: string(value.State), FailureCode: pgconv.TextNullable(value.FailureCode),
		UpdatedAt: pgconv.Timestamptz(value.UpdatedAt), IntentID: value.IntentID.UUID(),
		ExpectedState: string(expected),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing transaction failure")
	}

	return affected, nil
}

// SelectAll pages the state-filtered collection.
func (r *TransactionRepo) SelectAll(
	ctx context.Context,
	pager paging.PagerSQL, states ...transactiondomain.State,
) ([]*transactiondomain.Transaction, error) {
	rows, err := r.sql.TransactionSelectAll(ctx, r.Client(ctx), sqlc.TransactionSelectAllParams{
		States:  stateNames(states),
		OrderBy: pager.Field(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing transaction intents")
	}

	stored, err := r.decoder.Transactions(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding transaction intents")
	}

	return stored, nil
}

func (r *TransactionRepo) Count(ctx context.Context, states ...transactiondomain.State) (int64, error) {
	count, err := r.sql.TransactionCount(
		ctx,
		r.Client(ctx),
		stateNames(states),
	)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting transaction intents")
	}

	return count, nil
}

// ExpireSweep retires up to limit intents whose window elapsed before a
// decision or a signature landed, the longest overdue first, and reports how
// many it retired: a full batch means more may be due. It runs on the plain
// client, not a caller's transaction: the sweep is a background repair, and
// rows another transaction holds are left for the next call.
func (r *TransactionRepo) ExpireSweep(ctx context.Context, now time.Time, limit int32) (int64, error) {
	affected, err := r.sql.TransactionExpireSweep(ctx, r.Client(ctx), sqlc.TransactionExpireSweepParams{
		Now:        pgconv.Timestamptz(now),
		BatchLimit: int64(limit),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "expiring transaction intents")
	}

	return affected, nil
}

// FailOfOtherEpochs fails the account's transactions bound to a key epoch
// other than keyEpoch that are undecided or approved, under the code, and
// reports how many it failed. It runs inside the caller's unit: the switch
// of the account.
func (r *TransactionRepo) FailOfOtherEpochs(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64, code string, now time.Time,
) (int64, error) {
	affected, err := r.sql.TransactionFailOfOtherEpochs(ctx, r.TxClient(ctx), sqlc.TransactionFailOfOtherEpochsParams{
		Code: pgconv.Text(code), Now: pgconv.Timestamptz(now), AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "closing transactions of other key epochs")
	}

	return affected, nil
}

// FailSigningOfOtherEpochs fails the account's signing transactions bound
// to a key epoch other than keyEpoch whose signing attempt ended without
// success, under the code, and reports how many it failed. A transaction
// keeps its attempt. It runs inside the caller's unit: the switch of the
// account.
func (r *TransactionRepo) FailSigningOfOtherEpochs(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64, code string, now time.Time,
) (int64, error) {
	affected, err := r.sql.TransactionFailSigningOfOtherEpochs(ctx, r.TxClient(ctx),
		sqlc.TransactionFailSigningOfOtherEpochsParams{
			Code: pgconv.Text(code), Now: pgconv.Timestamptz(now), AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"closing signing transactions of other key epochs")
	}

	return affected, nil
}

// FailSigningLeftBehind fails, across every account, the signing
// transactions bound to a key epoch other than their account row's whose
// signing attempt is still pending or running, under the code, and reports
// how many it failed. It runs inside the restart reconciliation's unit,
// before the attempts a stopped process left live are ended there.
func (r *TransactionRepo) FailSigningLeftBehind(ctx context.Context, code string, now time.Time) (int64, error) {
	affected, err := r.sql.TransactionFailSigningLeftBehind(ctx, r.TxClient(ctx),
		sqlc.TransactionFailSigningLeftBehindParams{Code: pgconv.Text(code), Now: pgconv.Timestamptz(now)})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err),
			"closing signing transactions left behind by a key epoch change")
	}

	return affected, nil
}
