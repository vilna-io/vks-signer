package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// TransferRepo keeps the transfer tries the node admitted, one per account
// whatever its key epoch, its answers to requests for one seat of a try, one
// per try and seat, and the seat shares it restored as a seat's new holder,
// one per account. An answer belongs to its try and is deleted with it; so
// is a restored share, until an acceptance the node signed attests it and
// the share is detached from every try.
//
// The try lock and every write but the expiry sweep run inside the caller's
// unit, after the caller locked the try's vault row
// (VaultRepo.GetLockByVaultID); the sweep is one statement of its own. Only
// the signer process holds grants on the tables.
type TransferRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewTransferRepo(handle Handle) *TransferRepo {
	return &TransferRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// AccountTry reads the account's try, whatever its key epoch; false when
// there is none.
func (r *TransferRepo) AccountTry(ctx context.Context, accountID ids.AccountID) (*transfer.Try, bool, error) {
	row, found, err := lookup(r.sql.TransferTryFindByAccount(ctx, r.Client(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a transfer try")
	}

	if !found {
		return nil, false, nil
	}

	return r.decodeTry(row)
}

// LockAccountTry reads the account's try, whatever its key epoch, and locks
// its row for the rest of the caller's unit; false when there is none.
func (r *TransferRepo) LockAccountTry(ctx context.Context, accountID ids.AccountID) (*transfer.Try, bool, error) {
	row, found, err := lookup(r.sql.TransferTryGetLockByAccount(ctx, r.TxClient(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking a transfer try")
	}

	if !found {
		return nil, false, nil
	}

	return r.decodeTry(row)
}

// TryByAttempt reads the try admitted under the attempt; false when there is
// none.
func (r *TransferRepo) TryByAttempt(ctx context.Context, attemptID ids.AttemptID) (*transfer.Try, bool, error) {
	row, found, err := lookup(r.sql.TransferTryFindByAttempt(ctx, r.Client(ctx), attemptID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a transfer try by attempt")
	}

	if !found {
		return nil, false, nil
	}

	return r.decodeTry(row)
}

// PutTry stores a try and reports whether it did: false when the account
// already has a try at the key epoch, which is left as it is. Only the
// account and key epoch arbitrate the conflict, so a repeat of the same try
// is answered false rather than ErrAttemptReused only because the caller's
// vault row lock keeps a concurrent insert of it out. An attempt id the
// node stores for another account is transfer.ErrAttemptReused and stores
// nothing; a try of an account that holds one at another key epoch is a
// storage failure, since the caller deletes the account's stored try first,
// whatever its attempt. The unit cannot run further statements after either
// and the caller ends it.
func (r *TransferRepo) PutTry(ctx context.Context, t transfer.Try) (bool, error) {
	params, err := r.encoder.TransferTryInsert(t)
	if err != nil {
		return false, werr.Wrapf(err, "encoding a transfer try")
	}

	affected, err := r.sql.TransferTryInsert(ctx, r.TxClient(ctx), params)
	if constraintViolation(err, constraintTransferAttemptID) {
		return false, werr.Wrapf(transfer.ErrAttemptReused, "storing a transfer try")
	}

	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing a transfer try")
	}

	return affected == 1, nil
}

// DeleteTry deletes the try of the account at the key epoch with its
// answers; nothing when there is none.
func (r *TransferRepo) DeleteTry(ctx context.Context, accountID ids.AccountID, keyEpoch uint64) error {
	epoch, err := r.encoder.TransferKeyEpoch(keyEpoch)
	if err != nil {
		return werr.Wrapf(err, "deleting a transfer try")
	}

	_, err = r.sql.TransferTryDelete(ctx, r.TxClient(ctx), sqlc.TransferTryDeleteParams{
		AccountID: accountID.UUID(), KeyEpoch: epoch,
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting a transfer try")
	}

	return nil
}

// DeleteAborted deletes the try admitted under the attempt with its answers,
// only when it is the account's and its manifest has the hash, and reports
// whether it did.
func (r *TransferRepo) DeleteAborted(
	ctx context.Context, attemptID ids.AttemptID, accountID ids.AccountID, manifestHash string,
) (bool, error) {
	affected, err := r.sql.TransferTryDeleteAborted(ctx, r.TxClient(ctx), sqlc.TransferTryDeleteAbortedParams{
		AttemptID: attemptID.UUID(), AccountID: accountID.UUID(), ManifestHash: manifestHash,
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting an aborted transfer try")
	}

	return affected == 1, nil
}

// ExpireSweep deletes at most limit tries whose manifest window ended by now,
// the longest overdue first, with their answers, and reports how many it
// deleted. A try another unit holds is left for the next call; the caller
// repeats while a batch comes back full.
func (r *TransferRepo) ExpireSweep(ctx context.Context, now time.Time, limit int32) (int64, error) {
	affected, err := r.sql.TransferTryDeleteExpired(ctx, r.Client(ctx), sqlc.TransferTryDeleteExpiredParams{
		Now: pgconv.Timestamptz(now), BatchLimit: int64(limit),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "sweeping expired transfer tries")
	}

	return affected, nil
}

// Attest stores the restore attestation of the try of the account at the key
// epoch and reports whether it did: only on a try of role new admitted under
// the attempt, and only while it has none.
func (r *TransferRepo) Attest(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch uint64,
	attemptID ids.AttemptID,
	attestation transfer.Signed,
	at time.Time,
) (bool, error) {
	params, err := r.encoder.TransferTryAttest(accountID, keyEpoch, attemptID, attestation, at)
	if err != nil {
		return false, werr.Wrapf(err, "encoding a transfer attestation")
	}

	affected, err := r.sql.TransferTryAttest(ctx, r.TxClient(ctx), params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing a transfer attestation")
	}

	return affected == 1, nil
}

// AttestKey stores the key attestation of the try of the account at the
// key epoch and reports whether it did: only on the try admitted under the
// attempt, and only while it has none. One on a try of role new that holds
// no restore attestation, or out of the table's bounds, is a storage
// failure the table's checks raise; the unit cannot run further statements
// and the caller ends it.
func (r *TransferRepo) AttestKey(
	ctx context.Context,
	accountID ids.AccountID,
	keyEpoch uint64,
	attemptID ids.AttemptID,
	attestation transfer.Signed,
	at time.Time,
) (bool, error) {
	params, err := r.encoder.TransferTryAttestKey(accountID, keyEpoch, attemptID, attestation, at)
	if err != nil {
		return false, werr.Wrapf(err, "encoding a transfer key attestation")
	}

	affected, err := r.sql.TransferTryAttestKey(ctx, r.TxClient(ctx), params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing a transfer key attestation")
	}

	return affected == 1, nil
}

// PutAnswer stores an answer and reports whether it did: false when the try
// already has an answer for the seat, which is left as it is. An answer that
// names an attempt the account's stored try does not hold is
// transfer.ErrTryGone and stores nothing; the unit cannot run further
// statements and the caller ends it.
func (r *TransferRepo) PutAnswer(ctx context.Context, a transfer.Answer) (bool, error) {
	params, err := r.encoder.TransferAnswerInsert(a)
	if err != nil {
		return false, werr.Wrapf(err, "encoding a transfer answer")
	}

	affected, err := r.sql.TransferAnswerInsert(ctx, r.TxClient(ctx), params)
	if foreignKeyViolation(err, constraintTransferAnswerTry) {
		return false, werr.Wrapf(transfer.ErrTryGone, "storing a transfer answer")
	}

	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing a transfer answer")
	}

	return affected == 1, nil
}

// Answer reads the answer for the seat of the try of the account at the key
// epoch; false when there is none.
func (r *TransferRepo) Answer(
	ctx context.Context, accountID ids.AccountID, keyEpoch uint64, seat string,
) (*transfer.Answer, bool, error) {
	epoch, err := r.encoder.TransferKeyEpoch(keyEpoch)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading a transfer answer")
	}

	row, found, err := lookup(r.sql.TransferAnswerFind(ctx, r.Client(ctx), sqlc.TransferAnswerFindParams{
		AccountID: accountID.UUID(), KeyEpoch: epoch, Seat: seat,
	}))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a transfer answer")
	}

	if !found {
		return nil, false, nil
	}

	value, err := r.decoder.TransferAnswer(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a transfer answer")
	}

	return value, true, nil
}

// PutRestored stores the account's restored share in place of the one it
// holds, if any. The share it holds belongs to the account's one try, the
// try the next share names, so the attestations stand. A share an
// acceptance attests is never replaced: transfer.ErrShareAttested, and the
// stored share stays as it is. A share that names an attempt the account's
// stored try does not hold is transfer.ErrTryGone and stores
// nothing; the unit cannot run further statements and the caller ends it.
// It runs inside the caller's unit, after the caller locked the account's
// try row.
func (r *TransferRepo) PutRestored(ctx context.Context, share transfer.RestoredShare) error {
	params, err := r.encoder.RestoredShareInsert(share)
	if err != nil {
		return werr.Wrapf(err, "encoding a restored share")
	}

	previous, found, err := r.Restored(ctx, share.AccountID)
	if err != nil {
		return err
	}

	if found && previous.Attested() {
		return werr.Wrapf(transfer.ErrShareAttested, "storing a restored share")
	}

	if found {
		err = r.deleteAttached(ctx, previous.AccountID)
		if err != nil {
			return err
		}
	}

	_, err = r.sql.RestoredShareInsert(ctx, r.TxClient(ctx), params)
	if foreignKeyViolation(err, constraintRestoredShareTry) {
		return werr.Wrapf(transfer.ErrTryGone, "storing a restored share")
	}

	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing a restored share")
	}

	return nil
}

// Restored reads the account's restored share; false when there is none.
func (r *TransferRepo) Restored(ctx context.Context, accountID ids.AccountID) (*transfer.RestoredShare, bool, error) {
	row, found, err := lookup(r.sql.RestoredShareFind(ctx, r.Client(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a restored share")
	}

	if !found {
		return nil, false, nil
	}

	return r.decodeRestored(row)
}

// LockRestored reads the account's restored share and locks its row for the
// rest of the caller's unit; false when there is none.
func (r *TransferRepo) LockRestored(
	ctx context.Context, accountID ids.AccountID,
) (*transfer.RestoredShare, bool, error) {
	row, found, err := lookup(r.sql.RestoredShareGetLock(ctx, r.TxClient(ctx), accountID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking a restored share")
	}

	if !found {
		return nil, false, nil
	}

	return r.decodeRestored(row)
}

// Detach detaches the account's restored share from the try with the
// attempt, so that the share outlives every try of the account, and reports
// whether it did: false when the account holds no share of that attempt,
// one detached already included. It runs inside the caller's unit.
func (r *TransferRepo) Detach(ctx context.Context, accountID ids.AccountID, attemptID ids.AttemptID) (bool, error) {
	affected, err := r.sql.RestoredShareDetach(ctx, r.TxClient(ctx), sqlc.RestoredShareDetachParams{
		AccountID: accountID.UUID(), AttemptID: attemptID.UUID(),
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "detaching a restored share")
	}

	return affected == 1, nil
}

// Consume deletes the account's restored share that an acceptance attests,
// when its sealed hash is sealedHash, and reports whether it did: false when
// the account holds no detached share under that hash. The switch calls it
// for the one share it sealed again as the account's key material. It runs
// inside the caller's unit.
func (r *TransferRepo) Consume(ctx context.Context, accountID ids.AccountID, sealedHash string) (bool, error) {
	affected, err := r.sql.RestoredShareConsume(ctx, r.TxClient(ctx), sqlc.RestoredShareConsumeParams{
		AccountID: accountID.UUID(), SealedHash: sealedHash,
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "consuming a restored share")
	}

	return affected == 1, nil
}

// deleteAttached deletes the account's restored share while it is attached
// to a try. The statement deletes no detached share: one detached since the
// caller's read is attested, stays, and is transfer.ErrShareAttested.
func (r *TransferRepo) deleteAttached(ctx context.Context, accountID ids.AccountID) error {
	deleted, err := r.sql.RestoredShareDelete(ctx, r.TxClient(ctx), accountID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting a replaced restored share")
	}

	if deleted == 0 {
		return werr.Wrapf(transfer.ErrShareAttested, "storing a restored share")
	}

	return nil
}

// decodeRestored decodes a restored share that was found.
func (r *TransferRepo) decodeRestored(row sqlc.RestoredShare) (*transfer.RestoredShare, bool, error) {
	value, err := r.decoder.RestoredShare(row)
	if err != nil {
		return nil, false, werr.Wrapf(err, "decoding a restored share")
	}

	return value, true, nil
}

// decodeTry decodes a try that was found.
func (r *TransferRepo) decodeTry(row sqlc.TransferTry) (*transfer.Try, bool, error) {
	value, err := r.decoder.TransferTry(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding a transfer try")
	}

	return value, true, nil
}
