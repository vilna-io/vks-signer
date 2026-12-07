package postgres

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

type RPCSourceRepo struct {
	Handle

	sql *sqlc.Queries
}

func NewRPCSourceRepo(handle Handle) *RPCSourceRepo {
	return &RPCSourceRepo{Handle: handle, sql: sqlc.New()}
}
func (r *RPCSourceRepo) List(ctx context.Context) ([]rpcsource.Metadata, error) {
	rows, err := r.sql.RPCSourceList(ctx, r.Client(ctx))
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
	var none rpcsource.Source

	row, found, err := lookup(r.sql.RPCSourceGet(ctx, r.Client(ctx), chain))
	if err != nil {
		return none, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading RPC source")
	}
	if !found {
		return none, false, nil
	}
	metadata := rpcsource.Metadata{ChainGID: row.ChainGid, SourceID: ids.RPCSourceID(row.SourceID)}

	return rpcsource.Source{Metadata: metadata, ConfigCiphertext: row.ConfigCiphertext}, true, nil
}

func (r *RPCSourceRepo) Replace(ctx context.Context, source rpcsource.Source) error {
	err := r.sql.RPCSourceReplace(ctx, r.Client(ctx), sqlc.RPCSourceReplaceParams{
		ChainGid: source.ChainGID, SourceID: source.SourceID.UUID(), ConfigCiphertext: source.ConfigCiphertext,
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "replacing RPC source")
	}

	return nil
}

func (r *RPCSourceRepo) Delete(ctx context.Context, chain string) error {
	err := r.sql.RPCSourceDelete(ctx, r.Client(ctx), chain)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting RPC source")
	}

	return nil
}
