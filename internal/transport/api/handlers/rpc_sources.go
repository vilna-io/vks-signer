package handlers

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
)

func (h *Handler) ListRPCSources(ctx context.Context, _ oas.ListRPCSourcesParams) (oas.ListRPCSourcesRes, error) {
	items, err := h.rpcSources.List(ctx, decode.Principal(ctx))
	if err != nil {
		return nil, werr.Wrapf(err, "listing RPC source metadata")
	}

	return encode.ToRPCSourceList(items), nil
}
func (h *Handler) ReplaceRPCSource(ctx context.Context, req *oas.ReplaceRPCSourceRequest,
	params oas.ReplaceRPCSourceParams) (oas.ReplaceRPCSourceRes, error) {
	item, err := h.rpcSources.Replace(ctx, decode.Principal(ctx), decode.ToReplaceRPCSource(req, params))
	if err != nil {
		return nil, werr.Wrapf(err, "replacing RPC source")
	}

	return encode.ToRPCSourceResponse(item), nil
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
