package handlers

import (
	"context"
	"maps"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/rpcsourceservice"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
)

func rpcSourceItem(metadata rpcsource.Metadata) oas.RPCSource {
	return oas.RPCSource{ChainGid: metadata.ChainGID, SourceID: metadata.SourceID.UUID()}
}
func (h *Handler) ListRPCSources(ctx context.Context, _ oas.ListRPCSourcesParams) (oas.ListRPCSourcesRes, error) {
	items, err := h.rpcSources.List(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "listing RPC source metadata")
	}
	out := make([]oas.RPCSource, len(items))
	for i, item := range items {
		out[i] = rpcSourceItem(item)
	}

	return &oas.ListRPCSourcesResponse{Items: out}, nil
}
func (h *Handler) ReplaceRPCSource(ctx context.Context, req *oas.ReplaceRPCSourceRequest,
	params oas.ReplaceRPCSourceParams) (oas.ReplaceRPCSourceRes, error) {
	headers := map[string]string{}
	if req.Headers.Set {
		maps.Copy(headers, req.Headers.Value)
	}
	item, err := h.rpcSources.Replace(ctx, decode.Principal(ctx), rpcsourceservice.ReplaceDTO{
		ChainGID: params.ChainGid, Config: rpcsource.Config{Endpoint: req.Endpoint.String(), Headers: headers},
	})
	if err != nil {
		return nil, werr.Wrapf(err, "replacing RPC source")
	}
	out := rpcSourceItem(item)

	return &out, nil
}

func (h *Handler) DeleteRPCSource(
	ctx context.Context,
	params oas.DeleteRPCSourceParams,
) (oas.DeleteRPCSourceRes, error) {
	err := h.rpcSources.Delete(ctx, decode.Principal(ctx), params.ChainGid)
	if err != nil {
		return nil, werr.Wrapf(err, "deleting RPC source")
	}

	return &oas.DeleteRPCSourceNoContent{}, nil
}
