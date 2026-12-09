package handlers

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/ogen-go/ogen/ogenerrors"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/errorz"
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

func authError(err error) error {
	definitions := []struct {
		domain error
		public error
	}{
		{ogenerrors.ErrSecurityRequirementIsNotSatisfied, errorz.AuthUnauthorized},
		{auth.ErrUnauthorized, errorz.AuthUnauthorized}, {auth.ErrForbidden, errorz.AuthForbidden},
		{auth.ErrInvalidInput, errorz.RequestInvalid}, {auth.ErrStateConflict, errorz.AuthStateConflict},
		{auth.ErrPolicyInvalid, errorz.AuthPolicyInvalid}, {auth.ErrPasswordInvalid, errorz.AuthPasswordInvalid},
		{auth.ErrLoginConflict, errorz.UserLoginConflict}, {auth.ErrNotFound, errorz.UserNotFound},
		{auth.ErrOwnerProtected, errorz.UserOwnerProtected},
	}
	for _, definition := range definitions {
		if errors.Is(err, definition.domain) {
			return definition.public
		}
	}

	return err
}
