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

func (h *Handler) GetTransactionContext(
	ctx context.Context,
	p oas.GetTransactionContextParams,
) (oas.GetTransactionContextRes, error) {
	found, err := h.transactionContext.Get(ctx, decode.Principal(ctx), ids.IntentID(p.TransactionID))
	if errors.Is(err, errorz.TransactionNotFound) {
		return problem.NotFound(), nil
	}
	if err != nil {
		return nil, werr.Wrapf(err, "reading transaction context")
	}

	return encode.ToTransactionContext(found.Item), nil
}
