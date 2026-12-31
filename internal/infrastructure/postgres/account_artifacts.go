package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// EpochRepo persists one account's epoch rows: the immutable axis every
// ceremony and share of an epoch hangs from.
type EpochRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewEpochRepo(handle Handle) *EpochRepo {
	return &EpochRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Insert adopts a later epoch and reports whether it inserted a row. The first
// epoch does not pass through here -- it is born with its account in
// AccountRepo.Create's single transaction -- so false means the axis exists
// already, never the creation-order circle.
func (r *EpochRepo) Insert(ctx context.Context, value *account.Epoch) (bool, error) {
	_, err := r.sql.AccountEpochInsert(ctx, r.Client(ctx), r.encoder.EpochInsert(value))

	created, err := inserted(err)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting account epoch")
	}

	return created, nil
}

func (r *EpochRepo) GetByAccountIDAndKeyEpoch(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Epoch, bool, error) {
	row, found, err := lookup(r.sql.AccountEpochFindByAccountIDAndKeyEpoch(
		ctx, r.Client(ctx), sqlc.AccountEpochFindByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting account epoch")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.Epoch(row), true, nil
}

func (r *EpochRepo) GetLockByAccountIDAndKeyEpoch(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
) (*account.Epoch, bool, error) {
	client := r.TxClient(ctx)
	row, found, err := lookup(r.sql.AccountEpochGetLockByAccountIDAndKeyEpoch(
		ctx, client, sqlc.AccountEpochGetLockByAccountIDAndKeyEpochParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
		}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking account epoch")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.Epoch(row), true, nil
}

func (r *EpochRepo) UpdateState(ctx context.Context, value *account.Epoch) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.AccountEpochUpdateState(ctx, client, r.encoder.EpochState(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating account epoch state")
	}

	return affected, nil
}

// Close terminates every open epoch of an account. The schema admits one open
// epoch today; updating by account keeps the closure complete if later key
// epochs were prepared before the control arrived.
func (r *EpochRepo) Close(
	ctx context.Context,
	accountID ids.AccountID,
	reason string,
	updatedAt time.Time,
) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.AccountEpochClose(ctx, client, sqlc.AccountEpochCloseParams{
		AccountID:   accountID.UUID(),
		FailureCode: pgconv.Text(reason),
		UpdatedAt:   pgconv.Timestamptz(updatedAt),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "closing account epochs")
	}

	return affected, nil
}

func (r *EpochRepo) ListByAccountID(ctx context.Context, accountID ids.AccountID) ([]*account.Epoch, error) {
	rows, err := r.sql.AccountEpochListByAccountID(ctx, r.Client(ctx), accountID.UUID())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing account epochs")
	}

	return r.decoder.Epochs(rows), nil
}

// CeremonyAttemptRepo persists the Hub-minted ceremony attempts this signer
// adopted, on the (account, key epoch) axis each attempt runs over.
type CeremonyAttemptRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewCeremonyAttemptRepo(handle Handle) *CeremonyAttemptRepo {
	return &CeremonyAttemptRepo{
		Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New(),
	}
}

// Insert adopts an attempt and reports whether it inserted a row. False means
// the statement matched nothing: a row already holds the identifier, or the
// one-live-attempt lease over the account epoch is held by another attempt.
// The caller reads the identifier back to tell the two apart.
func (r *CeremonyAttemptRepo) Insert(ctx context.Context, value *account.Attempt) (bool, error) {
	_, err := r.sql.CeremonyAttemptInsert(ctx, r.Client(ctx), r.encoder.AttemptInsert(value))

	created, err := inserted(err)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting ceremony attempt")
	}

	return created, nil
}

func (r *CeremonyAttemptRepo) GetByAttemptID(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	row, found, err := lookup(r.sql.CeremonyAttemptFindByAttemptID(ctx, r.Client(ctx), attemptID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting ceremony attempt")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.Attempt(row), true, nil
}

func (r *CeremonyAttemptRepo) GetLockByAttemptID(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	client := r.TxClient(ctx)
	row, found, err := lookup(r.sql.CeremonyAttemptGetLockByAttemptID(ctx, client, attemptID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking ceremony attempt")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.Attempt(row), true, nil
}

func (r *CeremonyAttemptRepo) UpdateOutcome(ctx context.Context, value *account.Attempt) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.CeremonyAttemptUpdateOutcome(ctx, client, r.encoder.AttemptOutcome(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating ceremony attempt outcome")
	}

	return affected, nil
}

// SelectOthersForKind lists the same-axis attempts of one kind around the
// named one: the remint rule's read half, which decides whether a new
// attempt id may be adopted for an account epoch that already answered.
func (r *CeremonyAttemptRepo) SelectOthersForKind(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch int64,
	kind account.AttemptKind,
	exclude ids.AttemptID,
) ([]*account.Attempt, error) {
	rows, err := r.sql.CeremonyAttemptSelectOthersForKind(
		ctx, r.Client(ctx), sqlc.CeremonyAttemptSelectOthersForKindParams{
			AccountID: accountID.UUID(), KeyEpoch: keyEpoch,
			Kind: string(kind), AttemptID: exclude.UUID(),
		})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing same-kind ceremony attempts")
	}

	return r.decoder.Attempts(rows), nil
}
