// The vault half of the manager's surface: two reads, and the owner's
// confirmation of this signer's own removal.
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
	"github.com/vilna-io/vks-signer/internal/domain/vault"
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
// carries and the invitation to its first version has.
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

// ConfirmVaultRemoval records the owner's confirmation that this signer
// leaves the vault with the version whose hash they entered, and answers
// with the vault as it now stands. Nothing is signed.
func (h *Handler) ConfirmVaultRemoval(
	ctx context.Context,
	req *oas.ConfirmRemovalRequest,
	params oas.ConfirmVaultRemovalParams,
) (oas.ConfirmVaultRemovalRes, error) {
	recorded, err := h.vaults.ConfirmRemoval(ctx, decode.Principal(ctx),
		decode.ToConfirmRemovalDTO(params.VaultID, req))
	if err != nil {
		return removalRefusal(err)
	}

	response, err := encode.ToVaultResponse(recorded.Item)
	if err != nil {
		return nil, werr.Wrapf(err, "rendering the vault after the removal record")
	}

	return response, nil
}

// removalRefusal maps a refused removal record onto the responses the
// operation declares: vault.not_found, the restore mark, and
// vault.removal_not_allowed with its reason as the detail -- one of the
// reasons the contract names, which the service chose from a closed set and
// nothing the caller sent. A refusal without such a reason, and anything
// unclassified, travels as a handler error.
func removalRefusal(err error) (oas.ConfirmVaultRemovalRes, error) {
	switch {
	case errors.Is(err, errorz.VaultNotFound):
		return problem.NotFoundAs(errorz.Resolve(errorz.VaultNotFound)), nil
	case errors.Is(err, errorz.VaultRestoredFromBackup):
		return problem.Conflict(errorz.Resolve(errorz.VaultRestoredFromBackup)), nil
	case errors.Is(err, errorz.VaultRemovalNotAllowed):
		resolved := errorz.Resolve(err)

		reason, parseErr := vault.ParseRemovalRefusal(resolved.Params[errorz.ParamReason])
		if parseErr != nil {
			return nil, werr.Wrapf(errors.Join(err, parseErr), "a removal record was refused without a reason")
		}

		resolved.Detail = reason.String()

		return problem.Precondition(resolved), nil
	default:
		return nil, werr.Wrapf(err, "recording this signer's removal")
	}
}
