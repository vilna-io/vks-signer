package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/decode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/encode"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type VaultRepo struct {
	Handle

	sql     *sqlc.Queries
	decoder *decode.Decoder
	encoder *encode.Encoder
}

func NewVaultRepo(handle Handle) *VaultRepo {
	return &VaultRepo{Handle: handle, sql: sqlc.New(), decoder: decode.New(), encoder: encode.New()}
}

// Insert adopts a vault manifest as a fresh invitation and reports whether it
// inserted a row. False means a row already holds the vault id or the vault
// hash; a Hub re-announcing the very same manifest is an ordinary event, and
// the caller reads the row back to tell it from a reuse.
func (r *VaultRepo) Insert(ctx context.Context, value *vault.Vault) (bool, error) {
	_, err := r.sql.VaultInsert(ctx, r.Client(ctx), r.encoder.VaultInsert(value))

	created, err := inserted(err)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "inserting vault")
	}

	return created, nil
}

func (r *VaultRepo) GetByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	row, found, err := lookup(r.sql.VaultFindByVaultID(ctx, r.Client(ctx), vaultID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, true, nil
}

func (r *VaultRepo) GetByVaultHash(ctx context.Context, vaultHash string) (*vault.Vault, bool, error) {
	row, found, err := lookup(r.sql.VaultFindByVaultHash(ctx, r.Client(ctx), vaultHash))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting vault by hash")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, true, nil
}

func (r *VaultRepo) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	client := r.TxClient(ctx)
	row, found, err := lookup(r.sql.VaultGetLockByVaultID(ctx, client, vaultID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking vault")
	}
	if !found {
		return nil, false, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault")
	}

	return stored, true, nil
}

func (r *VaultRepo) UpdateDecision(ctx context.Context, value *vault.Vault) (int64, error) {
	client := r.TxClient(ctx)
	affected, err := r.sql.VaultUpdateDecision(ctx, client, r.encoder.VaultDecision(value))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "updating vault decision")
	}

	return affected, nil
}

// SelectAll pages the state-filtered collection.
func (r *VaultRepo) SelectAll(
	ctx context.Context,
	pager paging.PagerSQL,
	states ...vault.State,
) ([]*vault.Vault, error) {
	rows, err := r.sql.VaultSelectAll(ctx, r.Client(ctx), sqlc.VaultSelectAllParams{
		States:  stateNames(states),
		OrderBy: pager.Field(), OrderDesc: pager.Desc(),
		PageOffset: postgresInt64(pager.Offset()), PageLimit: postgresInt64(pager.Limit()),
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing vaults")
	}

	stored, err := r.decoder.Vaults(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vaults")
	}

	return stored, nil
}

func (r *VaultRepo) Count(ctx context.Context, states ...vault.State) (int64, error) {
	count, err := r.sql.VaultCount(
		ctx,
		r.Client(ctx),
		stateNames(states),
	)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "counting vaults")
	}

	return count, nil
}

// ExpireSweep retires up to limit invitations whose window elapsed without a
// manager decision, the longest overdue first, and reports how many it retired:
// a full batch means more may be due. It runs on the plain client, not a
// caller's transaction: the sweep is a background repair, nothing downstream
// reads the rows it touched inside the same transaction, and rows another
// transaction holds are left for the next call.
func (r *VaultRepo) ExpireSweep(ctx context.Context, now time.Time, limit int32) (int64, error) {
	affected, err := r.sql.VaultExpireSweep(ctx, r.Client(ctx), sqlc.VaultExpireSweepParams{
		Now:        pgconv.Timestamptz(now),
		BatchLimit: int64(limit),
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "expiring vault invitations")
	}

	return affected, nil
}
