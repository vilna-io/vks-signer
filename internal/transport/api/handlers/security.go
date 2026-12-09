package handlers

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/transport/api/decode"
)

func (h *Handler) HandleAuth(ctx context.Context, _ oas.OperationName, t oas.Auth) (context.Context, error) {
	active := decode.Activity(ctx)
	if !active.Valid {
		return ctx, auth.ErrUnauthorized
	}
	p, err := h.auth.Authenticate(ctx, t.Token, active.Val)
	if err != nil {
		return ctx, werr.Wrapf(err, "authenticating bearer")
	}

	return decode.WithPrincipal(ctx, p), nil
}
