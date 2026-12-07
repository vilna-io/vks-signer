package postgres

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type RPCSourceRepo struct {
	database *Database
	sql      *sqlc.Queries
}

func NewRPCSourceRepo(database *Database) *RPCSourceRepo {
	return &RPCSourceRepo{database: database, sql: sqlc.New()}
}
func (r *RPCSourceRepo) List(ctx context.Context) ([]rpcsource.Metadata, error) {
	rows, err := r.sql.RPCSourceList(ctx, r.database.client(ctx))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing RPC sources")
	}
	out := make([]rpcsource.Metadata, len(rows))
	for i, row := range rows {
		out[i] = rpcsource.Metadata{ChainGID: row.ChainGid, SourceID: ids.RPCSourceID(row.SourceID)}
	}

	return out, nil
}
func (r *RPCSourceRepo) Get(ctx context.Context, chain string) (rpcsource.Source, bool, error) {
	row, err := r.sql.RPCSourceGet(ctx, r.database.client(ctx), chain)
	if errors.Is(err, pgx.ErrNoRows) {
		var metadata rpcsource.Metadata

		return rpcsource.Source{Metadata: metadata, ConfigCiphertext: nil}, false, nil
	}
	if err != nil {
		return rpcsource.Source{}, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading RPC source")
	}
	metadata := rpcsource.Metadata{ChainGID: row.ChainGid, SourceID: ids.RPCSourceID(row.SourceID)}

	return rpcsource.Source{Metadata: metadata, ConfigCiphertext: row.ConfigCiphertext}, true, nil
}

func (r *RPCSourceRepo) Replace(ctx context.Context, source rpcsource.Source) error {
	err := r.sql.RPCSourceReplace(ctx, r.database.client(ctx), sqlc.RPCSourceReplaceParams{
		ChainGid: source.ChainGID, SourceID: source.SourceID.UUID(), ConfigCiphertext: source.ConfigCiphertext,
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "replacing RPC source")
	}

	return nil
}

func (r *RPCSourceRepo) Delete(ctx context.Context, chain string) error {
	err := r.sql.RPCSourceDelete(ctx, r.database.client(ctx), chain)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting RPC source")
	}

	return nil
}
