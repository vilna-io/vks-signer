package handlers

import (
	"context"
	"fmt"
	"maps"

	"github.com/vilna-io/vks-openapi/signer/oas"

	rpcsourceservice "github.com/vilna-io/vks-signer/internal/app/rpcsource_service"
	"github.com/vilna-io/vks-signer/internal/domain/rpcsource"
)

func rpcSourceItem(metadata rpcsource.Metadata) oas.RPCSource {
	return oas.RPCSource{ChainGid: metadata.ChainGID, SourceID: metadata.SourceID.UUID()}
}
func (h *Handler) ListRPCSources(ctx context.Context, _ oas.ListRPCSourcesParams) (oas.ListRPCSourcesRes, error) {
	items, err := h.rpcSources.List(ctx, principal(ctx))
	if err != nil {
		return nil, fmt.Errorf("listing RPC source metadata: %w", err)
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
	item, err := h.rpcSources.Replace(ctx, principal(ctx), rpcsourceservice.ReplaceDTO{
		ChainGID: params.ChainGid, Config: rpcsource.Config{Endpoint: req.Endpoint.String(), Headers: headers},
	})
	if err != nil {
		return nil, fmt.Errorf("replacing RPC source: %w", err)
	}
	out := rpcSourceItem(item)

	return &out, nil
}

func (h *Handler) DeleteRPCSource(
	ctx context.Context,
	params oas.DeleteRPCSourceParams,
) (oas.DeleteRPCSourceRes, error) {
	err := h.rpcSources.Delete(ctx, principal(ctx), params.ChainGid)
	if err != nil {
		return nil, fmt.Errorf("deleting RPC source: %w", err)
	}

	return &oas.DeleteRPCSourceNoContent{}, nil
}
