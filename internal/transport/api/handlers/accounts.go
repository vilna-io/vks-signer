// The account half of the manager's surface: two reads and no action. An
// account is born from a vault this signer accepted and moves through
// provisioning on its own; there is nothing a manager does TO one from here.

//nolint:dupl // accounts and vaults are separate contract resources whose read halves are deliberately the same list/get shape; folding them behind one generic handler would trade two named projections for an indirect one.
package handlers

import (
	"context"
	"errors"
	"fmt"

	"github.com/vilna-io/vks-openapi/signer/oas"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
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
	query := decode.ToPageQuery(params.Limit, params.Page, string(params.Sort.Or("")))

	resp, err := h.accounts.ListAndCount(ctx, principal(ctx), accountservice.ListDTO{
		Pagination: accountservice.Pagination{
			SortBy: query.SortBy, Limit: query.Limit, Page: query.Page,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("reading the account page: %w", err)
	}

	return &oas.ListAccountsResponse{
		Items: encode.ToAccounts(resp.Items),
		Pager: encode.ToPager(resp.Pager),
	}, nil
}

// GetAccount serves one account by the id the collection published. The
// resource {account_id} maps onto the domain AccountID — the same identifier
// the hub's account carries.
func (h *Handler) GetAccount(
	ctx context.Context,
	params oas.GetAccountParams,
) (oas.GetAccountRes, error) {
	found, err := h.accounts.Find(ctx, principal(ctx), ids.AccountIDFromUUID(params.AccountID))
	if err != nil {
		if errors.Is(err, errorz.AccountNotFound) {
			return problem.NotFound(), nil
		}

		return nil, fmt.Errorf("reading the account: %w", err)
	}

	return &oas.AccountResponse{Item: encode.ToAccount(found.Item)}, nil
}
