// The vault half of the manager's surface: two reads.
//
// The vault service raises errorz only — single-sentinel refusals with no
// domain twin — so the ladder below matches by identity against errorz and
// never needs the resolveOr fallback the dual-sentinel vocabularies carry.

package handlers

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
	"github.com/vilna-io/vks-signer/internal/transport/api/encode"
	"github.com/vilna-io/vks-signer/internal/transport/api/problem"
)

// ListVaults serves the vault collection this signer participates in.
func (h *Handler) ListVaults(
	ctx context.Context,
	params oas.ListVaultsParams,
) (oas.ListVaultsRes, error) {
	resp, err := h.vaults.ListAndCount(ctx, decode.Principal(ctx), decode.ToVaultListDTO(params))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the vault page")
	}

	response, err := encode.ToVaultList(resp.Items, resp.Pager, resp.Total)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the vault page")
	}

	return response, nil
}

// GetVault serves one vault by the id the collection published. The resource
// {vault_id} maps onto the domain VaultID — the same identifier the manifest
// carries and the invitation routes project.
func (h *Handler) GetVault(
	ctx context.Context,
	params oas.GetVaultParams,
) (oas.GetVaultRes, error) {
	found, err := h.vaults.Find(ctx, decode.Principal(ctx), ids.VaultID(params.VaultID))
	if err != nil {
		if errors.Is(err, errorz.VaultNotFound) {
			return problem.NotFound(), nil
		}

		return nil, werr.Wrapf(err, "reading the vault")
	}

	response, err := encode.ToVaultResponse(found.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the vault")
	}

	return response, nil
}
