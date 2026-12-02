package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
	"github.com/vilna-io/vks-signer/pkg/gokit/mix"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

type TransactionRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewTransactionRepo(database *Database) *TransactionRepo {
	return &TransactionRepo{database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

func (r *TransactionRepo) Insert(ctx context.Context, value *transactiondomain.Transaction) (bool, error) {
	params, err := r.encoder.TransactionInsert(value)
	if err != nil {
		return false, storageError(err, "encoding transaction intent")
	}

	_, err = r.sql.TransactionInsert(ctx, r.database.client(ctx), params)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, storageError(err, "inserting transaction intent")
	}

	existing, findErr := r.GetByIntentID(ctx, value.IntentID)
	if findErr != nil {
		return false, findErr
	}
	if existing != nil && existing.SameImmutableInput(value) {
		return false, nil
	}

	// The transaction Announce escape path classifies this refusal via
	// errors.Is in workers/announcement_responder's conflicting().
	return false, fmt.Errorf("transaction intent conflicts with persisted input: %w",
		errorz.TransactionImmutableMismatch)
}

func (r *TransactionRepo) GetByIntentID(
	ctx context.Context,
	intentID ids.IntentID,
) (*transactiondomain.Transaction, error) {
	row, err := r.sql.TransactionFindByIntentID(ctx, r.database.client(ctx), intentID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, storageError(err, "getting transaction intent")
	}

	stored, err := r.decoder.Transaction(row)
	if err != nil {
		return nil, storageError(err, "decoding transaction intent")
	}

	return stored, nil
}

func (r *TransactionRepo) GetLockByIntentID(
	ctx context.Context,
	intentID ids.IntentID,
) (*transactiondomain.Transaction, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.TransactionGetLockByIntentID(ctx, client, intentID.UUID())
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents absence as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, storageError(err, "locking transaction intent")
	}

	stored, err := r.decoder.Transaction(row)
	if err != nil {
		return nil, storageError(err, "decoding transaction intent")
	}

	return stored, nil
}

func (r *TransactionRepo) UpdateDecision(
	ctx context.Context,
	value *transactiondomain.Transaction,
) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.TransactionUpdateDecision(ctx, client, r.encoder.TransactionDecision(value))
	if err != nil {
		return 0, storageError(err, "updating transaction decision")
	}

	return affected, nil
}

func (r *TransactionRepo) UpdateSigningAttempt(
	ctx context.Context,
	value *transactiondomain.Transaction,
	previous ids.AttemptID,
) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.TransactionUpdateSigningAttempt(
		ctx,
		client,
		r.encoder.TransactionSigningAttempt(value, previous),
	)
	if err != nil {
		return 0, storageError(err, "adopting transaction signing attempt")
	}

	return affected, nil
}

func (r *TransactionRepo) UpdateResult(
	ctx context.Context,
	value *transactiondomain.Transaction,
	attempt ids.AttemptID,
) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.TransactionUpdateResult(ctx, client, r.encoder.TransactionResult(value, attempt))
	if err != nil {
		return 0, storageError(err, "storing exact transaction result")
	}

	return affected, nil
}

func (r *TransactionRepo) UpdateParticipation(
	ctx context.Context,
	value *transactiondomain.Transaction,
	attemptID ids.AttemptID,
) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}
	affected, err := r.sql.TransactionUpdateParticipation(
		ctx,
		client,
		r.encoder.TransactionParticipation(value, attemptID),
	)
	if err != nil {
		return 0, storageError(err, "storing signing participation")
	}

	return affected, nil
}

// SelectAll pages the state-filtered collection.
func (r *TransactionRepo) SelectAll(
	ctx context.Context,
	pager paging.PagerSQL, states ...transactiondomain.State,
) ([]*transactiondomain.Transaction, error) {
	rows, err := r.sql.TransactionSelectAll(ctx, r.database.client(ctx), sqlc.TransactionSelectAllParams{
		States:  mix.SliceConvert(states, func(state transactiondomain.State) string { return string(state) }),
		OrderBy: pager.OrderBy(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, storageError(err, "listing transaction intents")
	}

	stored, err := r.decoder.Transactions(rows)
	if err != nil {
		return nil, storageError(err, "decoding transaction intents")
	}

	return stored, nil
}

func (r *TransactionRepo) Count(ctx context.Context, states ...transactiondomain.State) (int64, error) {
	count, err := r.sql.TransactionCount(
		ctx,
		r.database.client(ctx),
		mix.SliceConvert(states, func(state transactiondomain.State) string { return string(state) }),
	)
	if err != nil {
		return 0, storageError(err, "counting transaction intents")
	}

	return count, nil
}

// ExpireSweep retires intents whose window elapsed before a decision or a
// signature landed. It runs on the plain client, not a caller's transaction:
// the sweep is a background repair over every due row at once.
func (r *TransactionRepo) ExpireSweep(ctx context.Context, now time.Time) (int64, error) {
	affected, err := r.sql.TransactionExpireSweep(ctx, r.database.client(ctx), encodeTimestamp(now))
	if err != nil {
		return 0, storageError(err, "expiring transaction intents")
	}

	return affected, nil
}
