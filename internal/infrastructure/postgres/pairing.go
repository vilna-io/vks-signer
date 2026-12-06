package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type HubPairingRepo struct {
	database *Database
	sql      *sqlc.Queries
	decoder  *decode.Decoder
	encoder  *encode.Encoder
}

func NewHubPairingRepo(database *Database) *HubPairingRepo {
	return &HubPairingRepo{database: database, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// hubPairingLockKey identifies the singleton in PostgreSQL's advisory-lock
// space. The value itself is arbitrary and only has to be stable and unshared;
// it is spelled here once so a second caller cannot invent a different one and
// think it serialized anything.
const hubPairingLockKey int64 = 0x5653_474e_5250_0001

// Lock serializes the singleton for the rest of the caller's transaction.
//
// It exists because FOR UPDATE cannot do this job: a row lock on an empty
// table locks nothing, so two confirmations racing an unpaired signer would
// both read "absent". pg_advisory_xact_lock locks a number rather than a row,
// is held until the transaction ends, and needs no row to exist.
func (r *HubPairingRepo) Lock(ctx context.Context) error {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return err
	}

	err = r.sql.HubPairingLock(ctx, client, hubPairingLockKey)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "serializing the Hub pairing")
	}

	return nil
}

func (r *HubPairingRepo) Get(ctx context.Context) (*pairing.HubPairing, error) {
	row, err := r.sql.HubPairingFind(ctx, r.database.client(ctx))
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents an absent singleton as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting Hub pairing")
	}

	return r.decoder.HubPairing(row), nil
}

func (r *HubPairingRepo) GetLock(ctx context.Context) (*pairing.HubPairing, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.HubPairingGetLock(ctx, client)
	if errors.Is(err, pgx.ErrNoRows) {
		//nolint:nilnil // Get contract represents an absent singleton as (nil, nil).
		return nil, nil
	}
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking Hub pairing")
	}

	return r.decoder.HubPairing(row), nil
}

// Insert stores the singleton, reporting false when one already exists. The
// schema's own uniqueness is the last word here: a caller that lost a race
// must read as the same stable conflict an existing pairing produces, not as a
// storage failure.
func (r *HubPairingRepo) Insert(ctx context.Context, value *pairing.HubPairing) (bool, error) {
	_, err := r.sql.HubPairingInsert(ctx, r.database.client(ctx), r.encoder.HubPairingInsert(value))
	if uniqueViolation(err) {
		return false, nil
	}

	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting Hub pairing")
	}

	return true, nil
}

func (r *HubPairingRepo) AdvanceSessionGeneration(
	ctx context.Context,
	updatedAt time.Time,
) (*pairing.HubPairing, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return nil, err
	}
	row, err := r.sql.HubPairingAdvanceSessionGeneration(
		ctx,
		client,
		encodeTimestamp(updatedAt),
	)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "advancing Hub session generation")
	}

	return r.decoder.HubPairing(row), nil
}
