package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type HubPairingRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewHubPairingRepo(handle Handle) *HubPairingRepo {
	return &HubPairingRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// hubPairingLockKey identifies the singleton in PostgreSQL's advisory-lock
// space. The value itself is arbitrary and only has to be stable and unshared;
// it is spelled here once so a second caller cannot invent a different one and
// think it serialized anything.
const hubPairingLockKey int64 = 0x5653_474e_5250_0001

// LockHubPairing serializes the singleton for the rest of the caller's transaction.
//
// It exists because FOR UPDATE cannot do this job: a row lock on an empty
// table locks nothing, so two confirmations racing an unpaired signer would
// both read "absent". pg_advisory_xact_lock locks a number rather than a row,
// is held until the transaction ends, and needs no row to exist.
func (r *HubPairingRepo) LockHubPairing(ctx context.Context) error {
	client := r.TxClient(ctx)

	err := r.sql.HubPairingLock(ctx, client, hubPairingLockKey)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "serializing the Hub pairing")
	}

	return nil
}

func (r *HubPairingRepo) Get(ctx context.Context) (*pairing.HubPairing, bool, error) {
	row, found, err := lookup(r.sql.HubPairingFind(ctx, r.Client(ctx)))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting Hub pairing")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.HubPairing(row), true, nil
}

func (r *HubPairingRepo) GetLockBySingleton(ctx context.Context) (*pairing.HubPairing, bool, error) {
	client := r.TxClient(ctx)
	row, found, err := lookup(r.sql.HubPairingGetLock(ctx, client))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking Hub pairing")
	}
	if !found {
		return nil, false, nil
	}

	return r.decoder.HubPairing(row), true, nil
}

// Insert stores the singleton, reporting false when one already exists. The
// schema's own uniqueness is the last word here: a caller that lost a race
// must read as the same stable conflict an existing pairing produces, not as a
// storage failure.
func (r *HubPairingRepo) Insert(ctx context.Context, value *pairing.HubPairing) (bool, error) {
	_, err := r.sql.HubPairingInsert(ctx, r.Client(ctx), r.encoder.HubPairingInsert(value))
	if uniqueViolation(err) {
		return false, nil
	}

	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting Hub pairing")
	}

	return true, nil
}

// AdvanceSessionGeneration moves the generation to the greater of the stored
// one plus one and now in Unix milliseconds. See the port for what the rule
// guarantees and what it assumes of the clock.
func (r *HubPairingRepo) AdvanceSessionGeneration(
	ctx context.Context,
	now time.Time,
) (*pairing.HubPairing, error) {
	client := r.TxClient(ctx)
	row, err := r.sql.HubPairingAdvanceSessionGeneration(
		ctx,
		client,
		sqlc.HubPairingAdvanceSessionGenerationParams{
			Floor:     now.UnixMilli(),
			UpdatedAt: pgconv.Timestamptz(now),
		},
	)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "advancing Hub session generation")
	}

	return r.decoder.HubPairing(row), nil
}
