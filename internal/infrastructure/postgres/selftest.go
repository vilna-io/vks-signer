package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// SelfTestRepo keeps the self-tests of transfer tries the node adopted, one
// per try and quorum and at most one live per try, and the count of
// self-tests per account and key epoch. A self-test belongs to its try and
// is deleted with it; a count outlives its tries until the sweep deletes it
// after its end.
//
// Put, the lock and TakeCount run inside the caller's unit, after the
// caller locked the try's vault row and the try; the lifecycle writes, the
// restart's mark aside, are one statement each. Only the signer process
// holds grants on the tables.
type SelfTestRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewSelfTestRepo(handle Handle) *SelfTestRepo {
	return &SelfTestRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Put adopts a self-test pending and reports whether it stored one: false
// when the attempt id is stored already, which is left as it is. A
// self-test of a try that is no longer stored is transfer.ErrTryGone, one
// for a quorum the try ran under another attempt is transfer.ErrQuorumUsed,
// and one while another self-test of the try is live is
// transfer.ErrSelfTestBusy; each stores nothing, the unit cannot run further
// statements and the caller ends it.
func (r *SelfTestRepo) Put(ctx context.Context, s transfer.SelfTest) (bool, error) {
	params, err := r.encoder.TransferSelfTestInsert(s)
	if err != nil {
		return false, werr.Wrapf(err, "encoding a transfer self-test")
	}

	affected, err := r.sql.TransferSelfTestInsert(ctx, r.TxClient(ctx), params)

	switch {
	case foreignKeyViolation(err, constraintSelfTestTry):
		return false, werr.Wrapf(transfer.ErrTryGone, "storing a transfer self-test")
	case constraintViolation(err, constraintSelfTestQuorum):
		return false, werr.Wrapf(transfer.ErrQuorumUsed, "storing a transfer self-test")
	case constraintViolation(err, constraintSelfTestOneLive):
		return false, werr.Wrapf(transfer.ErrSelfTestBusy, "storing a transfer self-test")
	case err != nil:
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing a transfer self-test")
	}

	return affected == 1, nil
}

// Attempt reads the lifecycle of the self-test under the attempt as an
// attempt of kind activation; false when there is none.
func (r *SelfTestRepo) Attempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	row, found, err := lookup(r.sql.TransferSelfTestFind(ctx, r.Client(ctx), attemptID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a transfer self-test")
	}

	if !found {
		return nil, false, nil
	}

	return r.decoder.TransferSelfTestAttempt(row), true, nil
}

// LockAttempt reads the lifecycle of the self-test under the attempt and
// locks its row for the rest of the caller's unit; false when there is none.
func (r *SelfTestRepo) LockAttempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	row, found, err := lookup(r.sql.TransferSelfTestGetLock(ctx, r.TxClient(ctx), attemptID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking a transfer self-test")
	}

	if !found {
		return nil, false, nil
	}

	return r.decoder.TransferSelfTestAttempt(row), true, nil
}

// SelfTest reads the self-test under the attempt as it was adopted; false
// when there is none.
func (r *SelfTestRepo) SelfTest(ctx context.Context, attemptID ids.AttemptID) (*transfer.SelfTest, bool, error) {
	row, found, err := lookup(r.sql.TransferSelfTestFind(ctx, r.Client(ctx), attemptID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a transfer self-test")
	}

	if !found {
		return nil, false, nil
	}

	return r.decodeSelfTest(row)
}

// ByQuorum reads the self-test of the try of the account at the key epoch
// for the quorum, in any order of its signers; false when there is none.
func (r *SelfTestRepo) ByQuorum(
	ctx context.Context, accountID ids.AccountID, keyEpoch uint64, quorum []ids.SignerID,
) (*transfer.SelfTest, bool, error) {
	epoch, err := r.encoder.TransferKeyEpoch(keyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading a transfer self-test by quorum")
	}

	row, found, err := lookup(r.sql.TransferSelfTestFindByQuorum(ctx, r.Client(ctx),
		sqlc.TransferSelfTestFindByQuorumParams{
			AccountID: accountID.UUID(), KeyEpoch: epoch, QuorumSignerIds: r.encoder.Quorum(quorum),
		}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a transfer self-test by quorum")
	}

	if !found {
		return nil, false, nil
	}

	return r.decodeSelfTest(row)
}

// HasLive reports whether the try of the account at the key epoch has a
// pending or running self-test.
func (r *SelfTestRepo) HasLive(ctx context.Context, accountID ids.AccountID, keyEpoch uint64) (bool, error) {
	epoch, err := r.encoder.TransferKeyEpoch(keyEpoch)
	if err != nil {
		return false, werr.Wrapf(err, "reading the live transfer self-test")
	}

	live, err := r.sql.TransferSelfTestHasLive(ctx, r.Client(ctx), sqlc.TransferSelfTestHasLiveParams{
		AccountID: accountID.UUID(), KeyEpoch: epoch,
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the live transfer self-test")
	}

	return live, nil
}

// Live reads the pending or running self-test of the try of the account at
// the key epoch; false when there is none.
func (r *SelfTestRepo) Live(
	ctx context.Context, accountID ids.AccountID, keyEpoch uint64,
) (*transfer.SelfTest, bool, error) {
	epoch, err := r.encoder.TransferKeyEpoch(keyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the live transfer self-test")
	}

	row, found, err := lookup(r.sql.TransferSelfTestFindLive(ctx, r.Client(ctx), sqlc.TransferSelfTestFindLiveParams{
		AccountID: accountID.UUID(), KeyEpoch: epoch,
	}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the live transfer self-test")
	}

	if !found {
		return nil, false, nil
	}

	return r.decodeSelfTest(row)
}

// Begin moves the self-test under the attempt from pending to running and
// reports whether it is running: a running one is left as it is and
// reported begun, so a repeat of a run that ended unclassified runs again.
// False when there is no live self-test under the attempt.
func (r *SelfTestRepo) Begin(ctx context.Context, attemptID ids.AttemptID, at time.Time) (bool, error) {
	affected, err := r.sql.TransferSelfTestBegin(ctx, r.Client(ctx), sqlc.TransferSelfTestBeginParams{
		StartedAt: pgconv.Timestamptz(at), AttemptID: attemptID.UUID(),
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "beginning a transfer self-test")
	}

	return affected == 1, nil
}

// Succeed stores the response of the running self-test under the attempt
// and reports whether it did; false when none is running under it.
func (r *SelfTestRepo) Succeed(
	ctx context.Context, attemptID ids.AttemptID, response []byte, responseHash string, at time.Time,
) (bool, error) {
	affected, err := r.sql.TransferSelfTestSucceed(ctx, r.Client(ctx),
		r.encoder.TransferSelfTestSucceed(attemptID, response, responseHash, at))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing a transfer self-test response")
	}

	return affected == 1, nil
}

// Fail ends the live self-test under the attempt in state, one of failed,
// expired and native_state_lost, with the code and the detail, and reports
// whether it did; false when none is live under it. An empty detail stores
// none.
func (r *SelfTestRepo) Fail(
	ctx context.Context, attemptID ids.AttemptID, state account.AttemptState, code, detail string, at time.Time,
) (bool, error) {
	params, err := r.encoder.TransferSelfTestFail(attemptID, state, code, detail, at)
	if err != nil {
		return false, werr.Wrapf(err, "encoding a transfer self-test failure")
	}

	affected, err := r.sql.TransferSelfTestFail(ctx, r.Client(ctx), params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "ending a transfer self-test")
	}

	return affected == 1, nil
}

// MarkNonTerminalNativeStateLost moves every pending or running self-test
// to native_state_lost and reports how many it moved. It runs in the
// caller's unit of the restart's reconciliation.
func (r *SelfTestRepo) MarkNonTerminalNativeStateLost(ctx context.Context, at time.Time) (int64, error) {
	affected, err := r.sql.TransferSelfTestMarkNonTerminalNativeStateLost(ctx, r.TxClient(ctx),
		pgconv.Timestamptz(at))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "marking live transfer self-tests lost")
	}

	return affected, nil
}

// ExpireOverdue ends the self-test under the attempt as expired and reports
// whether it did: only a live one whose deadline is not after at.
func (r *SelfTestRepo) ExpireOverdue(ctx context.Context, attemptID ids.AttemptID, at time.Time) (bool, error) {
	affected, err := r.sql.TransferSelfTestExpireOverdue(ctx, r.Client(ctx), sqlc.TransferSelfTestExpireOverdueParams{
		Now: pgconv.Timestamptz(at), AttemptID: attemptID.UUID(),
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "expiring a transfer self-test")
	}

	return affected == 1, nil
}

// TryOf reads the try the self-test under the attempt belongs to; false
// when there is no such self-test.
func (r *SelfTestRepo) TryOf(ctx context.Context, attemptID ids.AttemptID) (*transfer.Try, bool, error) {
	row, found, err := lookup(r.sql.TransferSelfTestTry(ctx, r.Client(ctx), attemptID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the try of a self-test")
	}

	if !found {
		return nil, false, nil
	}

	value, err := r.decoder.TransferTry(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding the try of a self-test")
	}

	return value, true, nil
}

// TakeCount counts one self-test of the account at the key epoch and
// reports whether it did: false when the count is at limit. A count whose
// end has passed by now counts as absent and starts again at one with
// expiresAt; a count that does not exist starts at one with expiresAt.
func (r *SelfTestRepo) TakeCount(
	ctx context.Context, accountID ids.AccountID, keyEpoch uint64, limit int32, expiresAt, now time.Time,
) (bool, error) {
	epoch, err := r.encoder.TransferKeyEpoch(keyEpoch)
	if err != nil {
		return false, werr.Wrapf(err, "taking a transfer self-test count")
	}

	_, err = r.sql.TransferSelfTestCountTake(ctx, r.TxClient(ctx), sqlc.TransferSelfTestCountTakeParams{
		AccountID: accountID.UUID(), KeyEpoch: epoch, ExpiresAt: pgconv.Timestamptz(expiresAt),
		Now: pgconv.Timestamptz(now), Cap: limit,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}

	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "taking a transfer self-test count")
	}

	return true, nil
}

// Started reads how many self-tests of the account at the key epoch the
// count holds at now: none when there is no count or its end has passed by
// now, as TakeCount treats it.
func (r *SelfTestRepo) Started(
	ctx context.Context, accountID ids.AccountID, keyEpoch uint64, now time.Time,
) (int32, error) {
	epoch, err := r.encoder.TransferKeyEpoch(keyEpoch)
	if err != nil {
		return 0, werr.Wrapf(err, "reading a transfer self-test count")
	}

	started, err := r.sql.TransferSelfTestCountStarted(ctx, r.Client(ctx), sqlc.TransferSelfTestCountStartedParams{
		AccountID: accountID.UUID(), KeyEpoch: epoch, Now: pgconv.Timestamptz(now),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a transfer self-test count")
	}

	return started, nil
}

// ExpireSweep deletes at most limit counts whose end has passed by now, the
// longest overdue first, and reports how many it deleted. A count another
// unit holds is left for the next call; the caller repeats while a batch
// comes back full.
func (r *SelfTestRepo) ExpireSweep(ctx context.Context, now time.Time, limit int32) (int64, error) {
	affected, err := r.sql.TransferSelfTestCountDeleteExpired(ctx, r.Client(ctx),
		sqlc.TransferSelfTestCountDeleteExpiredParams{Now: pgconv.Timestamptz(now), BatchLimit: int64(limit)})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "sweeping expired transfer self-test counts")
	}

	return affected, nil
}

// decodeSelfTest decodes a self-test that was found.
func (r *SelfTestRepo) decodeSelfTest(row sqlc.TransferSelfTest) (*transfer.SelfTest, bool, error) {
	value, err := r.decoder.TransferSelfTest(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a transfer self-test")
	}

	return value, true, nil
}
