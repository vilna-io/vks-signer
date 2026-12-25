package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// ErrVaultJoining is returned, wrapped, by RecoveryKeyRepo.Insert, PutSeen
// and BackupRepo.PutAccount for a vault the node is still joining or holds
// no row of: nothing is written, so the eviction of undecided joining vaults
// is never blocked. It is the domain's sentinel.
var ErrVaultJoining = backup.ErrVaultJoining

// ErrUndecodableKey is returned, wrapped, by Newest for a key row it read
// and could not decode: the statement succeeded, so the row is at fault, not
// the database. It is the domain's sentinel.
var ErrUndecodableKey = backup.ErrUndecodableKey

// ErrLowerIssue is returned, wrapped, by PutSeen for an announcement of a
// lower issue than the one recorded from its signer; nothing is written. It
// is the domain's sentinel.
var ErrLowerIssue = backup.ErrLowerIssue

// vaultsWithKeyPage is how many vaults one statement of VaultsWithKey reads.
const vaultsWithKeyPage = 256

// RecoveryKeyRepo keeps the node's own recovery keys and the newest
// announcement it verified from each other holder of a vault.
//
// Every method that writes runs inside the caller's unit, after the caller
// locked the vault row (VaultRepo.GetLockByVaultID). Rows are keyed by vault
// and issue, or by vault and signer: nothing a hub sends adds a row beyond
// those keys. A key is never rewritten or deleted. The signer process runs
// every method; the API runs HeldIssues, which reads only the columns that
// role is granted.
type RecoveryKeyRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewRecoveryKeyRepo(handle Handle) *RecoveryKeyRepo {
	return &RecoveryKeyRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Insert stores one of the node's own recovery keys and reports whether it
// did: false when the vault holds a key of that issue already, which is left
// as it is. For a vault the node is still joining, or one it holds no row
// of, nothing is stored and the answer is ErrVaultJoining.
func (r *RecoveryKeyRepo) Insert(ctx context.Context, key backup.OwnKey) (bool, error) {
	client := r.TxClient(ctx)

	params, err := r.encoder.RecoveryKeyInsert(key)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding recovery key")
	}

	row, err := r.sql.RecoveryKeyInsert(ctx, client, params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "storing recovery key")
	}

	if !row.Admitted {
		return false, werr.Wrapf(ErrVaultJoining, "storing recovery key")
	}

	return row.Written, nil
}

// Newest reads the node's own recovery key of a vault with the highest
// issue; false when it holds none. A row it read and cannot decode is
// ErrUndecodableKey.
func (r *RecoveryKeyRepo) Newest(ctx context.Context, vaultID ids.VaultID) (backup.OwnKey, bool, error) {
	var none backup.OwnKey

	row, found, err := lookup(r.sql.RecoveryKeyFindNewest(ctx, r.Client(ctx), r.encoder.VaultID(vaultID)))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading newest recovery key")
	}

	if !found {
		return none, false, nil
	}

	key, err := r.decoder.RecoveryKey(row)
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableKey, err),
			"decoding recovery key")
	}

	return key, true, nil
}

// OwnByIssue reads the node's own recovery key of a vault with the issue;
// false when it holds none. A row it read and cannot decode is
// ErrUndecodableKey.
func (r *RecoveryKeyRepo) OwnByIssue(
	ctx context.Context,
	vaultID ids.VaultID,
	issue uint64,
) (*backup.OwnKey, bool, error) {
	params, err := r.encoder.RecoveryKeyByIssue(vaultID, issue)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding a recovery key issue")
	}

	row, found, err := lookup(r.sql.RecoveryKeyFindByIssue(ctx, r.Client(ctx), params))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading a recovery key by issue")
	}

	if !found {
		return nil, false, nil
	}

	key, err := r.decoder.RecoveryKey(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableKey, err),
			"decoding recovery key")
	}

	return &key, true, nil
}

// HeldOwn reads the issues of the node's own recovery keys of a vault,
// ascending.
func (r *RecoveryKeyRepo) HeldOwn(ctx context.Context, vaultID ids.VaultID) ([]uint64, error) {
	rows, err := r.sql.RecoveryKeySelectIssues(ctx, r.Client(ctx), r.encoder.VaultID(vaultID))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading own recovery key issues")
	}

	held, err := r.decoder.Issues(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding own recovery key issues")
	}

	return held, nil
}

// VaultsWithoutKey lists one page, ascending by vault id and at most limit,
// of the vaults after the given one that the node holds a seat in through a
// final version and has no recovery key for: accepted or joined, the seat not
// given up, not restored from a backup. The zero id starts from the first
// vault.
func (r *RecoveryKeyRepo) VaultsWithoutKey(
	ctx context.Context, after ids.VaultID, limit int32,
) ([]ids.VaultID, error) {
	rows, err := r.sql.RecoveryKeySelectVaultsWithout(ctx, r.Client(ctx), r.encoder.VaultsWithoutKey(after, limit))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing vaults without recovery key")
	}

	return r.decoder.VaultIDs(rows), nil
}

// VaultsWithKey lists every vault the node holds a recovery key for,
// ascending by id. It reads them a page at a time, each statement bounded,
// so a reader that needs one view of them runs it inside its unit.
func (r *RecoveryKeyRepo) VaultsWithKey(ctx context.Context) ([]ids.VaultID, error) {
	var (
		result []ids.VaultID
		after  ids.VaultID
	)

	for {
		rows, err := r.sql.RecoveryKeySelectVaultsWith(ctx, r.Client(ctx),
			r.encoder.VaultsWithKey(after, vaultsWithKeyPage))
		if err != nil {
			return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing vaults with recovery key")
		}

		page := r.decoder.VaultIDs(rows)
		result = append(result, page...)

		if len(page) < vaultsWithKeyPage {
			return result, nil
		}

		after = page[len(page)-1]
	}
}

// Seen reads the newest announcement the node verified from each other
// holder of a vault, by signer.
func (r *RecoveryKeyRepo) Seen(ctx context.Context, vaultID ids.VaultID) ([]backup.SeenKey, error) {
	rows, err := r.sql.RecoveryKeySeenSelectByVault(ctx, r.Client(ctx), r.encoder.VaultID(vaultID))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading seen recovery keys")
	}

	seen, err := r.decoder.SeenKeys(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding seen recovery keys")
	}

	return seen, nil
}

// PutSeen records the newest announcement the node verified from a holder,
// at updatedAt: one row per vault and signer, replaced in place by one of
// the same or a higher issue. A recorded conflict stays recorded. A lower
// issue than the stored one is ErrLowerIssue, and a vault the node is still
// joining, or holds no row of, ErrVaultJoining; nothing is written then.
func (r *RecoveryKeyRepo) PutSeen(ctx context.Context, seen backup.SeenKey, updatedAt time.Time) error {
	client := r.TxClient(ctx)

	params, err := r.encoder.SeenUpsert(seen, updatedAt)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding seen recovery key")
	}

	row, err := r.sql.RecoveryKeySeenUpsert(ctx, client, params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording seen recovery key")
	}

	switch {
	case !row.Admitted:
		return werr.Wrapf(ErrVaultJoining, "recording seen recovery key")
	case !row.Written:
		return werr.Wrapf(ErrLowerIssue, "recording seen recovery key")
	default:
		return nil
	}
}

// MarkConflict records, once, that the node saw a second announcement of the
// issue it holds from a signer, and reports whether it did: false when one
// is recorded already, or when the node holds no announcement of the signer.
func (r *RecoveryKeyRepo) MarkConflict(
	ctx context.Context, vaultID ids.VaultID, signerID ids.SignerID, at time.Time,
) (bool, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.RecoveryKeySeenMarkConflict(ctx, client, r.encoder.SeenConflict(vaultID, signerID, at))
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording recovery key conflict")
	}

	return affected == 1, nil
}

// HeldIssues reads the recovery key issues each signer of a vault still
// holds: the held issues of the newest announcement seen from each other
// holder, and under self the issues of the node's own keys. It reads two
// tables, so it runs inside the caller's unit or consistent read; the API
// role may run it.
func (r *RecoveryKeyRepo) HeldIssues(
	ctx context.Context, vaultID ids.VaultID, self ids.SignerID,
) (backup.HeldIssues, error) {
	client := r.TxClient(ctx)

	seen, err := r.sql.RecoveryKeySeenSelectHeld(ctx, client, r.encoder.VaultID(vaultID))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading held recovery key issues")
	}

	own, err := r.sql.RecoveryKeySelectIssues(ctx, client, r.encoder.VaultID(vaultID))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading own recovery key issues")
	}

	held, err := r.decoder.HeldIssues(seen, self, own)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding held recovery key issues")
	}

	return held, nil
}
