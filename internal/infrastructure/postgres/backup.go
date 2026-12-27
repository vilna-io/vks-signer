package postgres

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// ErrAccountInAnotherVault is returned, wrapped, by PutAccount and
// InsertRound when the account's backup record names another vault (or, for
// a round, there is none); nothing is written. It is the domain's sentinel.
var ErrAccountInAnotherVault = backup.ErrAccountInAnotherVault

// ErrRoundNotInState is returned, wrapped, by RecordAttestation and Confirm
// when the round was not moved: no such round is stored, or it is not in the
// state the move starts from. Nothing is written then. It is the domain's
// sentinel, so the application layer recognises it.
var ErrRoundNotInState = backup.ErrRoundNotInState

// BackupRepo keeps the backup rounds of the accounts the node takes part in
// backing up: one record per account, the rounds with their recovery key
// sets, the verified copies the node holds and the pins of each seat's own
// public share.
//
// A round only moves forward, started, then attested, then confirmed: each
// move is one statement guarded by the state it starts from, and a move that
// matched no round is ErrRoundNotInState, never a silent success. Every
// statement is keyed by account (or by vault for the restorability read), so
// what a hub sends adds no row and no cost beyond those keys.
//
// Every method that writes runs inside the caller's unit, after the caller
// locked the vault row (VaultRepo.GetLockByVaultID). The signer process runs
// every method; the API runs ConfirmedRounds, which reads only the columns
// that role is granted, and can read neither a copy nor a round's own copy,
// attestation or result.
type BackupRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewBackupRepo(handle Handle) *BackupRepo {
	return &BackupRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Account reads the backup record of an account; false when there is none.
func (r *BackupRepo) Account(ctx context.Context, accountID ids.AccountID) (backup.AccountRounds, bool, error) {
	var none backup.AccountRounds

	row, found, err := lookup(r.sql.BackupAccountFind(ctx, r.Client(ctx), r.encoder.AccountID(accountID)))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading backup account")
	}

	if !found {
		return none, false, nil
	}

	return r.decoder.BackupAccount(row), true, nil
}

// PutAccount stores the backup record of an account at updatedAt, over the
// one stored. The greatest round id never moves back, and the newest
// confirmed round with its target moves only to a greater round id: a lower
// or absent one leaves them as stored. An account stays in its vault: a
// record naming another vault than the stored one is ErrAccountInAnotherVault,
// and a vault the node is still joining, or holds no row of, ErrVaultJoining;
// nothing is written then.
func (r *BackupRepo) PutAccount(ctx context.Context, a backup.AccountRounds, updatedAt time.Time) error {
	client := r.TxClient(ctx)

	row, err := r.sql.BackupAccountUpsert(ctx, client, r.encoder.BackupAccountUpsert(a, updatedAt))
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing backup account")
	}

	switch {
	case !row.Admitted:
		return werr.Wrapf(ErrVaultJoining, "storing backup account")
	case !row.Written:
		return werr.Wrapf(ErrAccountInAnotherVault, "storing backup account")
	default:
		return nil
	}
}

// Round reads one round of an account with its key set; false when there is
// none. A round whose stored key set does not have the hash stored with it
// is refused.
func (r *BackupRepo) Round(
	ctx context.Context, accountID ids.AccountID, roundID ids.RoundID,
) (backup.Round, bool, error) {
	client := r.TxClient(ctx)

	var none backup.Round

	row, found, err := lookup(r.sql.BackupRoundFind(ctx, client, r.encoder.RoundKey(accountID, roundID)))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading backup round")
	}

	if !found {
		return none, false, nil
	}

	keys, err := r.sql.BackupRoundKeySelect(ctx, client, r.encoder.RoundKeysKey(accountID, roundID))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading backup round key set")
	}

	round, err := r.decoder.Round(row, keys)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding backup round")
	}

	return round, true, nil
}

// InsertRound stores a round the node starts taking part in, in state
// started, with the entries of its key set. A round is stored only under the
// vault the account's backup record names: otherwise, or with no record, it
// is ErrAccountInAnotherVault and nothing is written.
func (r *BackupRepo) InsertRound(ctx context.Context, round backup.Round) error {
	client := r.TxClient(ctx)

	params, keys, err := r.encoder.RoundInsert(round)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding backup round")
	}

	affected, err := r.sql.BackupRoundInsert(ctx, client, params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing backup round")
	}

	if affected != 1 {
		return werr.Wrapf(ErrAccountInAnotherVault, "storing backup round")
	}

	for _, key := range keys {
		err = r.sql.BackupRoundKeyInsert(ctx, client, key)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing backup round key")
		}
	}

	return nil
}

// DeleteStarted deletes the account's started round, with its key set, and
// reports how many it deleted (0 or 1).
func (r *BackupRepo) DeleteStarted(ctx context.Context, accountID ids.AccountID) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.BackupRoundDeleteStarted(ctx, client, r.encoder.AccountID(accountID))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting started backup round")
	}

	return affected, nil
}

// CountUnconfirmed counts every stored attested round of the account, one
// vault version and one account certificate, older or newer than the newest
// round the node confirmed: started and confirmed rounds are not counted,
// nor rounds of another version or another certificate.
func (r *BackupRepo) CountUnconfirmed(
	ctx context.Context, accountID ids.AccountID, vaultHash, certificateHash string,
) (int64, error) {
	count, err := r.sql.BackupRoundCountUnconfirmed(ctx, r.Client(ctx),
		r.encoder.CountUnconfirmed(accountID, vaultHash, certificateHash))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting unconfirmed backup rounds")
	}

	return count, nil
}

// Copies reads the copies the node holds of one round, by seat.
func (r *BackupRepo) Copies(ctx context.Context, accountID ids.AccountID, roundID ids.RoundID) ([]backup.Copy, error) {
	rows, err := r.sql.BackupCopySelect(ctx, r.Client(ctx), r.encoder.CopiesKey(accountID, roundID))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading backup copies")
	}

	return r.decoder.Copies(rows), nil
}

// CopyForRestore reads the copy of the seat of the account whose backup
// hash is backupHash, with the vault, the version and the key set of the
// round it was stored under; false when the node holds no such copy. The
// stored key set must have the hash stored with its round, else the read is
// refused. It reads two statements, so it runs inside the caller's unit or
// consistent read.
func (r *BackupRepo) CopyForRestore(
	ctx context.Context, accountID ids.AccountID, seat, backupHash string,
) (*transfer.StoredCopy, bool, error) {
	client := r.TxClient(ctx)

	row, found, err := lookup(r.sql.BackupCopyFindForRestore(ctx, client,
		r.encoder.CopyForRestore(accountID, seat, backupHash)))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a backup copy")
	}

	if !found {
		return nil, false, nil
	}

	keys, err := r.sql.BackupRoundKeySelect(ctx, client, r.encoder.RoundKeysKey(accountID, ids.RoundID(row.RoundID)))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a backup copy's key set")
	}

	stored, err := r.decoder.StoredCopy(row, keys)
	if err != nil {
		return nil, false, werr.Wrapf(err, "decoding a backup copy")
	}

	return stored, true, nil
}

// HasCopyOfSeat reports whether the node holds a copy of the seat of the
// account, in any round.
func (r *BackupRepo) HasCopyOfSeat(ctx context.Context, accountID ids.AccountID, seat string) (bool, error) {
	found, err := r.sql.BackupCopyExistsForSeat(ctx, r.Client(ctx), r.encoder.CopyOfSeat(accountID, seat))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the copies of a seat")
	}

	return found, nil
}

// SeatShares reads every own public share the node stores for a seat of the
// account, in a copy of any round or in the seat's pin, once each, by seat;
// a seat it stores nothing for has no entry.
func (r *BackupRepo) SeatShares(ctx context.Context, accountID ids.AccountID) (map[string][][]byte, error) {
	rows, err := r.sql.BackupCopySelectSeatShares(ctx, r.Client(ctx), accountID.UUID())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the seat shares of an account")
	}

	shares := make(map[string][][]byte)
	for _, row := range rows {
		shares[row.Seat] = append(shares[row.Seat], bytes.Clone(row.OwnPublicShare))
	}

	return shares, nil
}

// CopiesForInventory reads the copies the node holds of the account under
// vaultID, by seat and then round, at most one past what one inventory
// lists: pairing.MaxInventoryEntries+1 entries mean the list would be cut
// short. An account whose backup record names another vault, or that has no
// record, has none.
func (r *BackupRepo) CopiesForInventory(
	ctx context.Context, vaultID ids.VaultID, accountID ids.AccountID,
) ([]pairing.InventoryEntry, error) {
	rows, err := r.sql.BackupCopySelectForInventory(
		ctx,
		r.Client(ctx),
		r.encoder.CopiesForInventory(vaultID, accountID),
	)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading the copies of an account")
	}

	return r.decoder.InventoryEntries(rows), nil
}

// RecordAttestation moves a started round to attested with the node's
// signed attestation and stores the copies it verified, at attestedAt. A
// round that is not started is ErrRoundNotInState and no copy is stored.
func (r *BackupRepo) RecordAttestation(
	ctx context.Context,
	accountID ids.AccountID,
	roundID ids.RoundID,
	attestation backup.Signed,
	copies []backup.Copy,
	attestedAt time.Time,
) error {
	client := r.TxClient(ctx)

	params := make([]sqlc.BackupCopyInsertParams, 0, len(copies))

	for _, value := range copies {
		param, err := r.encoder.CopyInsert(accountID, roundID, value, attestedAt)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding backup copy")
		}

		params = append(params, param)
	}

	attest := r.encoder.RoundAttest(accountID, roundID, attestation, attestedAt)

	affected, err := r.sql.BackupRoundAttest(ctx, client, attest)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "attesting backup round")
	}

	if affected != 1 {
		return werr.Wrapf(ErrRoundNotInState, "attesting backup round")
	}

	for _, param := range params {
		err = r.sql.BackupCopyInsert(ctx, client, param)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing backup copy")
		}
	}

	return nil
}

// Pins reads the pins of every seat of an account, by seat.
func (r *BackupRepo) Pins(ctx context.Context, accountID ids.AccountID) ([]backup.Pin, error) {
	rows, err := r.sql.BackupPinSelect(ctx, r.Client(ctx), r.encoder.AccountID(accountID))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading backup pins")
	}

	return r.decoder.Pins(rows), nil
}

// InsertPin pins a seat's own public share and reports whether it did: false
// when the seat is pinned already, whose pin stays.
func (r *BackupRepo) InsertPin(ctx context.Context, pin backup.Pin) (bool, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.BackupPinInsert(ctx, client, r.encoder.PinInsert(pin))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing backup pin")
	}

	return affected == 1, nil
}

// MarkPinMismatch records, once, that the node saw a copy of a seat that
// does not carry the pinned share, and reports whether it did: false when
// one is recorded already, or when the seat is not pinned.
func (r *BackupRepo) MarkPinMismatch(
	ctx context.Context, accountID ids.AccountID, seat string, at time.Time,
) (bool, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.BackupPinMarkMismatch(ctx, client, r.encoder.PinMismatch(accountID, seat, at))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording backup pin mismatch")
	}

	return affected == 1, nil
}

// Confirm moves an attested round to confirmed with the holders'
// attestations that confirmed it, at the instant given. A round that is not
// attested is ErrRoundNotInState and nothing changes.
func (r *BackupRepo) Confirm(
	ctx context.Context,
	accountID ids.AccountID,
	roundID ids.RoundID,
	result []backup.SignedAttestation,
	at time.Time,
) error {
	client := r.TxClient(ctx)

	params, err := r.encoder.RoundConfirm(accountID, roundID, result, at)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding backup round result")
	}

	affected, err := r.sql.BackupRoundConfirm(ctx, client, params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "confirming backup round")
	}

	if affected != 1 {
		return werr.Wrapf(ErrRoundNotInState, "confirming backup round")
	}

	return nil
}

// DeleteOlderCopies deletes the account's copies of the listed seats in
// rounds older than roundID, and reports how many it deleted. It deletes
// only once roundID is confirmed, and only the seats roundID holds a copy
// of: a newer round, another seat, a seat the confirmed round holds no copy
// of, and every copy while roundID is not confirmed or not stored keep
// theirs.
func (r *BackupRepo) DeleteOlderCopies(
	ctx context.Context, accountID ids.AccountID, roundID ids.RoundID, seats []string,
) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.BackupCopyDeleteOlder(ctx, client, r.encoder.DeleteOlderCopies(accountID, roundID, seats))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting older backup copies")
	}

	return affected, nil
}

// DeleteEmptyRounds deletes the account's rounds that hold no copy, except
// the started one, keep and the newest round the account's record names as
// confirmed, and reports how many it deleted.
func (r *BackupRepo) DeleteEmptyRounds(ctx context.Context, accountID ids.AccountID, keep ids.RoundID) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.BackupRoundDeleteEmpty(ctx, client, r.encoder.DeleteEmptyRounds(accountID, keep))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting empty backup rounds")
	}

	return affected, nil
}

// ConfirmedRounds reads the confirmed rounds of a vault, each with its key
// set, the seats of the copies the node holds of it and, for an account the
// node does not hold, the certificate file. A round whose stored key set
// does not have the hash stored with it is refused. It reads three tables,
// so it runs inside the caller's unit or consistent read; the API role may
// run it.
func (r *BackupRepo) ConfirmedRounds(ctx context.Context, vaultID ids.VaultID) ([]backup.ConfirmedRound, error) {
	client := r.TxClient(ctx)
	key := r.encoder.VaultID(vaultID)

	rounds, err := r.sql.BackupRoundSelectConfirmedByVault(ctx, client, key)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading confirmed backup rounds")
	}

	keys, err := r.sql.BackupRoundKeySelectConfirmedByVault(ctx, client, key)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading confirmed backup round keys")
	}

	seats, err := r.sql.BackupCopySelectConfirmedSeatsByVault(ctx, client, key)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading confirmed backup copy seats")
	}

	confirmed, err := r.decoder.ConfirmedRounds(vaultID, rounds, keys, seats)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding confirmed backup rounds")
	}

	return confirmed, nil
}
