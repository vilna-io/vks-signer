// The vault half of the manager's surface: two reads.
//
// The vault service raises errorz only — single-sentinel refusals with no
// domain twin — so the ladder below matches by identity against errorz and
// never needs the resolveOr fallback the dual-sentinel vocabularies carry.

//nolint:dupl // the twin of accounts.go's directive: same read shape, different aggregate and different refusal vocabulary (errorz single sentinels here).
package handlers

import (
	"context"
	"errors"
	"fmt"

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
	resp, err := h.vaults.ListAndCount(ctx, principal(ctx), decode.ToVaultListDTO(params))
	if err != nil {
		return nil, fmt.Errorf("reading the vault page: %w", err)
	}

	return &oas.ListVaultsResponse{
		Items: encode.ToVaults(resp.Items),
		Pager: encode.ToPager(resp.Pager),
	}, nil
}

// GetVault serves one vault by the id the collection published. The resource
// {vault_id} maps onto the domain VaultID — the same identifier the manifest
// carries and the invitation routes project.
func (h *Handler) GetVault(
	ctx context.Context,
	params oas.GetVaultParams,
) (oas.GetVaultRes, error) {
	found, err := h.vaults.Find(ctx, principal(ctx), ids.VaultIDFromUUID(params.VaultID))
	if err != nil {
		if errors.Is(err, errorz.VaultNotFound) {
			return problem.NotFound(), nil
		}

		return nil, fmt.Errorf("reading the vault: %w", err)
	}

	return &oas.VaultResponse{Item: encode.ToVault(found.Item)}, nil
}
