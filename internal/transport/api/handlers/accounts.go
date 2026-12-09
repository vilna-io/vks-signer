// The account half of the manager's surface: two reads and no action. An
// account is born from a vault this signer accepted and moves through
// provisioning on its own; there is nothing a manager does TO one from here.

//nolint:dupl // the account and vault reads are the same list-and-get shape over different aggregates, services and projections; a generic helper would hide which service each operation reaches and what its not-found is, the facts these files state.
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

// ListAccounts serves the accounts this signer holds shares for, across every
// accepted vault.
func (h *Handler) ListAccounts(
	ctx context.Context,
	params oas.ListAccountsParams,
) (oas.ListAccountsRes, error) {
	resp, err := h.accounts.ListAndCount(ctx, decode.Principal(ctx), decode.ToAccountListDTO(params))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the account page")
	}

	return encode.ToAccountList(resp.Items, resp.Pager, resp.Total), nil
}

// GetAccount serves one account by the id the collection published. The
// resource {account_id} maps onto the domain AccountID — the same identifier
// the hub's account carries.
func (h *Handler) GetAccount(
	ctx context.Context,
	params oas.GetAccountParams,
) (oas.GetAccountRes, error) {
	found, err := h.accounts.Find(ctx, decode.Principal(ctx), ids.AccountID(params.AccountID))
	if err != nil {
		if errors.Is(err, errorz.AccountNotFound) {
			return problem.NotFound(), nil
		}

		return nil, werr.Wrapf(err, "reading the account")
	}

	return encode.ToAccountResponse(found.Item), nil
}
